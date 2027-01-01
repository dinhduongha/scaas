//! Backend SQLite (A1.2): một kết nối, WAL, `synchronous = FULL`, transaction `BEGIN IMMEDIATE` (mọi writer xếp
//! hàng trên khoá ghi của file); owner lock = `flock` trên `<db>.lock` (thay `locking_mode = EXCLUSIVE`).
use std::fs::File;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};
// AssertSqlSafe: only the constants LIVE_SQL and FEEDS are ever formatted into SQL; every value is bound.
use sqlx::{AssertSqlSafe, Sqlite, Transaction};

use super::*;

const LIVE_SQL: &str = "('queued', 'leased', 'signed', 'broadcast')";
/// `~node`: the node's own jobs (T21 L63b: the ML-DSA cache parts a lane sends for a `register`, NODE-JOB-0029).
const RESERVED: [&str; 4] = ["~gateway", "~mesh", "~dex", "~node"];
/// Feed tables with a purge floor in `meta('<table>_floor')`.
const FEEDS: [&str; 2] = ["job_event", "feed_item"];

pub struct SqliteStore {
    pub(crate) pool: SqlitePool,
    id: Identity,
    /// Giữ `flock` suốt đời process; thả = mất quyền chủ.
    _lock: File,
    lock_path: PathBuf,
    /// `(dev, ino)` của file khoá đang giữ: file bị xoá/thay ⇒ process khác khoá được file mới (A1.1).
    lock_id: (u64, u64),
    #[cfg(test)]
    commit_unknown: std::sync::atomic::AtomicBool,
}

fn hex16() -> String {
    alloy::hex::encode(rand::random::<[u8; 16]>())
}

impl SqliteStore {
    /// Store có sẵn. File vắng mặt ⇒ từ chối (review F5): volume chưa mount hay url gõ sai không bao giờ âm thầm
    /// thành một store trống mới (store_id mới, mất journal và G2).
    pub async fn open(url: &str, owner: &str) -> Result<Self> {
        Self::open_with(url, owner, false).await
    }

    /// `scaas-node store init`: tạo store MỚI (file 0600); file đã có ⇒ từ chối.
    pub async fn create(url: &str, owner: &str) -> Result<Self> {
        Self::open_with(url, owner, true).await
    }

    async fn open_with(url: &str, owner: &str, create: bool) -> Result<Self> {
        if url.contains(":memory:") || url.contains("mode=memory") {
            return Err(StoreError::Invalid(
                "an in-memory store has no owner lock".into(),
            ));
        }
        let opts = SqliteConnectOptions::from_str(url)?
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let file = opts.get_filename().to_path_buf();
        let io = |p: &std::path::Path, e: std::io::Error| {
            StoreError::Invalid(format!("{}: {e}", p.display()))
        };
        if create {
            // -wal/-shm inherit the database file's mode (SQLite unix VFS).
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)
                .map_err(|e| io(&file, e))?;
        } else if !file.exists() {
            return Err(StoreError::Invalid(format!(
                "store {} not found; run `scaas-node store init --config <node.toml>` for a new node", file.display())));
        }
        // One lock file per database file, whatever path names it (a symlink is the same store).
        let file = std::fs::canonicalize(&file).map_err(|e| io(&file, e))?;
        let opts = opts.filename(&file);
        let mut lock_path = file.into_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| io(&lock_path, e))?;
        lock.try_lock()
            .map_err(|e| StoreError::Owned(format!("{}: {e}", lock_path.display())))?;
        let lock_id = lock
            .metadata()
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| io(&lock_path, e))?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        sqlx::migrate!("migrations/sqlite").run(&pool).await?;
        let now = now_ms();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO meta (name, value) VALUES ('store_id', ?) ON CONFLICT (name) DO NOTHING",
        )
        .bind(hex16())
        .execute(&mut *tx)
        .await?;
        let incarnation = hex16();
        let epoch: i64 = sqlx::query_scalar(
            "UPDATE store_owner SET epoch = epoch + 1, incarnation = ?, owner = ?, since = ? WHERE id = 1 RETURNING epoch")
            .bind(&incarnation).bind(owner).bind(now).fetch_one(&mut *tx).await?;
        let store_id: String = sqlx::query_scalar("SELECT value FROM meta WHERE name = 'store_id'")
            .fetch_one(&mut *tx)
            .await?;
        let restore: String =
            sqlx::query_scalar("SELECT value FROM meta WHERE name = 'restore_epoch'")
                .fetch_one(&mut *tx)
                .await?;
        for ns in RESERVED {
            sqlx::query("INSERT INTO namespace (name, state, created_at, updated_at) VALUES (?, 'active', ?, ?) \
                         ON CONFLICT (name) DO NOTHING")
                .bind(ns).bind(now).bind(now).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        let restore_epoch = restore
            .parse()
            .map_err(|_| StoreError::Invalid(format!("meta restore_epoch {restore}")))?;
        Ok(Self {
            pool,
            id: Identity {
                store_id,
                incarnation,
                epoch,
                restore_epoch,
            },
            _lock: lock,
            lock_path,
            lock_id,
            #[cfg(test)]
            commit_unknown: Default::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn drop_lock_for_test(&self) {
        self._lock.unlock().unwrap();
    }

    /// Lần commit kế tiếp của `transition` thành công nhưng báo `Unknown` (mất kết nối sau COMMIT).
    #[cfg(test)]
    pub(crate) fn inject_commit_unknown(&self) {
        self.commit_unknown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn begin(&self) -> Result<Transaction<'static, Sqlite>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM store_owner WHERE id = 1")
            .fetch_one(&mut *tx)
            .await?;
        if epoch != self.id.epoch {
            return Err(StoreError::NotOwner);
        }
        Ok(tx)
    }

    async fn transition_tx(
        &self,
        uid: i64,
        from: State,
        to: State,
        f: &Fields,
        now: i64,
    ) -> Result<Transition> {
        let mut tx = self.begin().await?;
        type Row = (
            String,
            Option<String>,
            bool,
            Option<String>,
            Option<String>,
            String,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT state, tx_hash, hold, lane_hint, lane_label, chain_key FROM job WHERE uid = ?",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        let (state, tx_hash, hold, hint, leased_by, chain_key) = row.ok_or(StoreError::NotFound)?;
        let state = State::try_from(state).map_err(StoreError::Invalid)?;
        let moved = Transition::Moved { state, tx_hash };
        if late_noop(from, to) || state != from {
            return Ok(moved);
        }
        let lane = if to == Leased {
            f.lane_label.as_deref()
        } else {
            None
        };
        // its outer nonce has a receipt: whatever could settle it is known
        if matches!(from, Signed | Broadcast) && !matches!(to, Broadcast | Consumed) {
            sqlx::query(
                "DELETE FROM pool_nonce_tx WHERE job_uid = ?1 \
                 AND outer_nonce = (SELECT outer_nonce FROM job WHERE uid = ?1)",
            )
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        }
        if to == Leased && (hold || hint.is_some_and(|h| Some(h.as_str()) != lane)) {
            return Ok(moved);
        }
        if to == Leased {
            let known: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM lane WHERE chain_key = ? AND label = ?")
                    .bind(&chain_key)
                    .bind(lane)
                    .fetch_optional(&mut *tx)
                    .await?;
            if known.is_none() {
                return Err(StoreError::Invalid(format!(
                    "lane {chain_key}/{} is not in the store",
                    lane.unwrap_or("")
                )));
            }
        }
        if to == Signed && f.lane_label.is_some() && f.lane_label != leased_by {
            return Err(StoreError::Invalid(format!(
                "job {uid} is leased by {}, not by this lane",
                leased_by.unwrap_or_default()
            )));
        }
        let n = sqlx::query(
            "UPDATE job SET state = ?1, updated_at = ?2,
               lane_label  = CASE WHEN ?1 = 'queued' THEN NULL ELSE COALESCE(?3, lane_label) END,
               claim_block = CASE WHEN ?1 = 'queued' THEN NULL ELSE COALESCE(?4, claim_block) END,
               outer_nonce = CASE WHEN ?1 = 'queued' THEN NULL ELSE COALESCE(?5, outer_nonce) END,
               tx_hash     = CASE WHEN ?1 = 'queued' THEN NULL ELSE COALESCE(?6, tx_hash) END,
               last_error  = COALESCE(?7, last_error),
               attempt_count = attempt_count + (CASE WHEN ?1 = 'signed' THEN 1 ELSE 0 END)
             WHERE uid = ?8 AND state = ?9",
        )
        .bind(to.as_str())
        .bind(now)
        .bind(lane)
        .bind(if to == Leased { f.claim_block } else { None })
        .bind(f.outer_nonce)
        .bind(&f.tx_hash)
        .bind(&f.error)
        .bind(uid)
        .bind(from.as_str())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Ok(moved);
        }
        if let Some(nonce) = f.outer_nonce {
            // check_transition: a nonce arrives only with `signed`.
            let n = sqlx::query("UPDATE lane SET journal_max = MAX(COALESCE(journal_max, ?1), ?1) \
                                 WHERE (chain_key, label) = (SELECT chain_key, lane_label FROM job WHERE uid = ?2)")
                .bind(nonce).bind(uid).execute(&mut *tx).await?.rows_affected();
            if n == 0 {
                return Err(StoreError::Invalid(format!(
                    "job {uid}: its lane is not in the store"
                )));
            }
        }
        if let (true, Some(n), Some(h), Some(l)) =
            (f.nonce_tx, f.outer_nonce, &f.tx_hash, &leased_by)
        {
            nonce_tx_in(&mut tx, &chain_key, l, n, h, "operation", uid).await?;
        }
        let seq = event(&mut tx, uid, f.error.as_deref(), now).await?;
        tx.commit().await?;
        #[cfg(test)]
        if self
            .commit_unknown
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Db(sqlx::Error::PoolClosed));
        }
        Ok(Transition::Ok { seq })
    }

    async fn accept_once(&self, j: &NewJob, now: i64) -> Result<Option<Accept>> {
        let mut tx = self.begin().await?;
        let max: i64 = sqlx::query_scalar("SELECT max_live_jobs FROM namespace WHERE name = ?")
            .bind(&j.namespace)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| StoreError::Invalid(format!("unknown namespace {}", j.namespace)))?;
        let rows: Vec<JobRow> = sqlx::query_as(
            "SELECT * FROM job WHERE namespace = ? AND origin_scope = ? AND origin_producer = ? AND origin_key = ? \
             ORDER BY generation DESC")
            .bind(&j.namespace).bind(&j.origin.scope).bind(&j.origin.producer).bind(&j.origin.key)
            .fetch_all(&mut *tx).await?;
        if let Some(r) = rows.iter().find(|r| r.generation == j.origin.generation) {
            let same =
                r.kind == "tombstone" || r.payload_hash.as_deref() == Some(&j.payload_hash[..]);
            return Ok(Some(if same {
                Accept::Existing(r.clone())
            } else {
                Accept::IdempotencyMismatch { uid: r.uid }
            }));
        }
        // rows are ordered by generation DESC: the first one above ours is the newest.
        if let Some(r) = rows.iter().find(|r| r.generation > j.origin.generation) {
            return Ok(Some(Accept::Superseded { uid: r.uid }));
        }
        // §4: a purged origin key is never re-accepted because its payload has expired.
        if j.valid_until.saturating_mul(1000) <= now {
            return Ok(Some(Accept::Expired));
        }
        if let Some(r) = rows
            .iter()
            .find(|r| r.generation < j.origin.generation && r.state.is_live())
        {
            return Ok(Some(Accept::PreviousGenerationLive { uid: r.uid }));
        }
        // NODE-GW-0011: the gateway's cap is each chain's own
        let live: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM job WHERE namespace = ?1 AND state IN {LIVE_SQL} \
             AND (?1 <> '~gateway' OR chain_key = ?2)"
        )))
        .bind(&j.namespace)
        .bind(&j.chain_key)
        .fetch_one(&mut *tx)
        .await?;
        if live >= max {
            return Ok(Some(Accept::Quota));
        }
        let uid = next(&mut tx, "job").await?;
        let ins = sqlx::query(
            "INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, generation, client_ref, chain_key, \
               kind, digest, payload, payload_hash, valid_until, valid_until_block, lane_hint, bus_scope, private_window_secs, \
               state, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)")
            .bind(uid).bind(&j.namespace).bind(&j.origin.scope).bind(&j.origin.producer).bind(&j.origin.key)
            .bind(j.origin.generation).bind(&j.client_ref).bind(&j.chain_key).bind(&j.kind)
            .bind(j.digest.map(|d| d.to_vec())).bind(&j.payload).bind(&j.payload_hash[..]).bind(j.valid_until)
            .bind(j.valid_until_block.map(|b| b.to_vec())).bind(&j.lane_hint).bind(&j.bus_scope).bind(j.private_window_secs).bind(now).bind(now)
            .execute(&mut *tx).await;
        if let Err(e) = ins {
            return match unique_constraint(&e) {
                Some("job_live_digest") => Ok(Some(Accept::DuplicateDigest)),
                Some(_) => Ok(None), // job_origin: a concurrent insert won, re-run the SELECT
                None => Err(e.into()),
            };
        }
        event(&mut tx, uid, None, now).await?;
        let row = job_row(&mut tx, uid).await?;
        tx.commit().await?;
        Ok(Some(Accept::Created(row)))
    }

    async fn cancel_in(
        &self,
        tx: &mut Transaction<'static, Sqlite>,
        uid: i64,
        now: i64,
    ) -> Result<Cancel> {
        let Some(row) = sqlx::query_as::<_, JobRow>("SELECT * FROM job WHERE uid = ?")
            .bind(uid)
            .fetch_optional(&mut **tx)
            .await?
        else {
            return Ok(Cancel::NotFound);
        };
        // PWR-0014 step 4: a send of the job may still land: no cancel, the job unchanged
        let unsettled: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM job WHERE namespace = ? AND client_ref = ? AND state IN {LIVE_SQL}"
        )))
        .bind(crate::submit::OWN_NAMESPACE)
        .bind(super::sends_ref(uid))
        .fetch_one(&mut **tx)
        .await?;
        Ok(match (row.state, row.published_at) {
            (Cancelled, _) => Cancel::Cancelled(row),
            (state, published) if unsettled > 0 => Cancel::TooLate {
                state,
                published: published.is_some(),
            },
            (Queued | Leased, None) => {
                sqlx::query("UPDATE job SET state = 'cancelled', last_error = 'cancelled', updated_at = ? WHERE uid = ?")
                    .bind(now).bind(uid).execute(&mut **tx).await?;
                event(tx, uid, Some("cancelled"), now).await?;
                Cancel::Cancelled(job_row(tx, uid).await?)
            }
            (Queued, Some(_)) => {
                sqlx::query("UPDATE job SET hold = 1, updated_at = ? WHERE uid = ?")
                    .bind(now)
                    .bind(uid)
                    .execute(&mut **tx)
                    .await?;
                Cancel::TooLate {
                    state: Queued,
                    published: true,
                }
            }
            (state, published) => Cancel::TooLate {
                state,
                published: published.is_some(),
            },
        })
    }
}

/// SQLite báo danh sách cột, không báo tên constraint: ánh xạ ngược về tên trong DDL (A1.3).
pub(crate) fn unique_constraint(e: &sqlx::Error) -> Option<&'static str> {
    let db = e.as_database_error()?;
    if db.kind() != sqlx::error::ErrorKind::UniqueViolation {
        return None;
    }
    let m = db.message();
    if m.contains("job_live_digest") || m.ends_with("job.chain_key, job.digest") {
        Some("job_live_digest")
    } else if m.ends_with(
        "job.namespace, job.origin_scope, job.origin_producer, job.origin_key, job.generation",
    ) {
        Some("job_origin")
    } else {
        None
    }
}

async fn next(tx: &mut SqliteConnection, counter: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "UPDATE seq_counter SET value = value + 1 WHERE name = ? RETURNING value",
    )
    .bind(counter)
    .fetch_one(tx)
    .await?)
}

/// `job_event` = snapshot của dòng sau chuyển trạng thái; cùng transaction cập nhật `job.last_seq`.
async fn event(tx: &mut SqliteConnection, uid: i64, error: Option<&str>, now: i64) -> Result<i64> {
    let seq = next(&mut *tx, "job_event").await?;
    sqlx::query("INSERT INTO job_event (seq, job_uid, namespace, state, tx_hash, outer_nonce, signer, error, at) \
                 SELECT ?1, uid, namespace, state, tx_hash, outer_nonce, lane_label, ?3, ?4 FROM job WHERE uid = ?2")
        .bind(seq).bind(uid).bind(error).bind(now).execute(&mut *tx).await?;
    sqlx::query("UPDATE job SET last_seq = ? WHERE uid = ?")
        .bind(seq)
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    Ok(seq)
}

async fn nonce_tx_in(
    tx: &mut SqliteConnection,
    chain_key: &str,
    lane: &str,
    nonce: i64,
    hash: &str,
    kind: &str,
    job_uid: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO pool_nonce_tx (chain_key, lane_label, outer_nonce, tx_hash, kind, job_uid, restore_epoch) \
         VALUES (?, ?, ?, ?, ?, ?, (SELECT CAST(value AS INTEGER) FROM meta WHERE name = 'restore_epoch')) \
         ON CONFLICT (chain_key, lane_label, outer_nonce, tx_hash) DO NOTHING",
    )
    .bind(chain_key)
    .bind(lane)
    .bind(nonce)
    .bind(hash)
    .bind(kind)
    .bind(job_uid)
    .execute(tx)
    .await?;
    Ok(())
}

async fn job_row(tx: &mut SqliteConnection, uid: i64) -> Result<JobRow> {
    Ok(sqlx::query_as("SELECT * FROM job WHERE uid = ?")
        .bind(uid)
        .fetch_one(tx)
        .await?)
}

async fn audit_in(tx: &mut SqliteConnection, e: &AuditEntry, now: i64) -> Result<AuditRow> {
    let prev: Vec<u8> =
        sqlx::query_scalar("SELECT row_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or_else(|| vec![0; 32]);
    let seq = next(&mut *tx, "audit").await?;
    let hash = audit_hash(&prev, seq, now, e);
    sqlx::query("INSERT INTO audit_log (seq, at, actor_kind, iss, sub, roles, method, route, target, before, after, \
                 result, request_id, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(seq).bind(now).bind(&e.actor_kind).bind(&e.iss).bind(&e.sub).bind(&e.roles).bind(&e.method)
        .bind(&e.route).bind(&e.target).bind(&e.before).bind(&e.after).bind(e.result).bind(&e.request_id)
        .bind(&prev).bind(&hash[..]).execute(&mut *tx).await?;
    Ok(sqlx::query_as("SELECT * FROM audit_log WHERE seq = ?")
        .bind(seq)
        .fetch_one(tx)
        .await?)
}

fn boot_audit(target: String, after: &impl Serialize) -> AuditEntry {
    AuditEntry {
        actor_kind: "bootstrap".into(),
        method: "BOOTSTRAP".into(),
        route: "node.toml".into(),
        target: Some(target),
        after: serde_json::to_string(after).ok(),
        request_id: "bootstrap".into(),
        ..Default::default()
    }
}

#[async_trait]
impl Backend for SqliteStore {
    fn identity(&self) -> &Identity {
        &self.id
    }

    async fn head_seq(&self, counter: &str) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT value FROM seq_counter WHERE name = ?")
                .bind(counter)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn accept(&self, job: &NewJob, now_ms: i64) -> Result<Accept> {
        for _ in 0..3 {
            if let Some(a) = self.accept_once(job, now_ms).await? {
                return Ok(a);
            }
        }
        Err(StoreError::Invalid(
            "accept: the origin race did not settle in 3 tries".into(),
        ))
    }

    async fn transition(
        &self,
        uid: i64,
        from: State,
        to: State,
        f: &Fields,
        now_ms: i64,
    ) -> Result<Transition> {
        check_transition(from, to, f)?;
        match self.transition_tx(uid, from, to, f, now_ms).await {
            Err(StoreError::Db(e)) => Ok(Transition::Unknown(e.to_string())),
            other => other,
        }
    }

    async fn cancel(&self, uid: i64, now_ms: i64) -> Result<Cancel> {
        let mut tx = self.begin().await?;
        let c = self.cancel_in(&mut tx, uid, now_ms).await?;
        tx.commit().await?;
        Ok(c)
    }

    async fn cancel_by_origin(
        &self,
        namespace: &str,
        o: &Origin,
        valid_until: i64,
        now_ms: i64,
    ) -> Result<Cancel> {
        let mut tx = self.begin().await?;
        let uid: Option<i64> = sqlx::query_scalar(
            "SELECT uid FROM job WHERE namespace = ? AND origin_scope = ? AND origin_producer = ? AND origin_key = ? \
             AND generation = ?")
            .bind(namespace).bind(&o.scope).bind(&o.producer).bind(&o.key).bind(o.generation)
            .fetch_optional(&mut *tx).await?;
        let c = match uid {
            Some(uid) => self.cancel_in(&mut tx, uid, now_ms).await?,
            None => {
                let uid = next(&mut tx, "job").await?;
                sqlx::query("INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, generation, \
                               chain_key, kind, valid_until, state, last_error, created_at, updated_at) \
                             VALUES (?, ?, ?, ?, ?, ?, '', 'tombstone', ?, 'cancelled', 'cancelled', ?, ?)")
                    .bind(uid).bind(namespace).bind(&o.scope).bind(&o.producer).bind(&o.key).bind(o.generation)
                    .bind(valid_until).bind(now_ms).bind(now_ms).execute(&mut *tx).await?;
                event(&mut tx, uid, Some("cancelled"), now_ms).await?;
                Cancel::Cancelled(job_row(&mut tx, uid).await?)
            }
        };
        tx.commit().await?;
        Ok(c)
    }

    async fn publish(&self, uid: i64, now_ms: i64) -> Result<bool> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE job SET published_at = ?1, updated_at = ?1 \
                             WHERE uid = ?2 AND state = 'queued' AND published_at IS NULL",
        )
        .bind(now_ms)
        .bind(uid)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n > 0)
    }

    async fn job(&self, uid: i64) -> Result<Option<JobRow>> {
        Ok(sqlx::query_as("SELECT * FROM job WHERE uid = ?")
            .bind(uid)
            .fetch_optional(&self.pool)
            .await?)
    }

    async fn job_events(&self, after: i64, limit: i64) -> Result<Vec<JobEvent>> {
        Ok(
            sqlx::query_as("SELECT * FROM job_event WHERE seq > ? ORDER BY seq LIMIT ?")
                .bind(after)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    async fn journal_max(&self, chain_key: &str, lane: &str) -> Result<Option<i64>> {
        let v: Option<Option<i64>> =
            sqlx::query_scalar("SELECT journal_max FROM lane WHERE chain_key = ? AND label = ?")
                .bind(chain_key)
                .bind(lane)
                .fetch_optional(&self.pool)
                .await?;
        Ok(v.flatten())
    }

    async fn lane_journal(&self, chain_key: &str, lane: &str) -> Result<Vec<JobRow>> {
        Ok(sqlx::query_as("SELECT * FROM job WHERE chain_key = ? AND lane_label = ? AND state IN ('signed', 'broadcast') \
                           ORDER BY outer_nonce")
            .bind(chain_key).bind(lane).fetch_all(&self.pool).await?)
    }

    async fn queued_jobs(
        &self,
        namespace: &str,
        chain_key: &str,
        lane: &str,
        now: i64,
        limit: i64,
    ) -> Result<Vec<JobRow>> {
        Ok(sqlx::query_as("SELECT * FROM job WHERE chain_key = ? AND state = 'queued' AND namespace = ? AND hold = 0 \
                           AND (lane_hint IS NULL OR lane_hint = ?) AND valid_until >= ? ORDER BY updated_at, uid LIMIT ?")
            .bind(chain_key).bind(namespace).bind(lane).bind(now).bind(limit).fetch_all(&self.pool).await?)
    }

    async fn expired_jobs(
        &self,
        namespace: &str,
        chain_key: &str,
        lane: &str,
        now: i64,
        after: i64,
        limit: i64,
    ) -> Result<Vec<JobRow>> {
        Ok(sqlx::query_as("SELECT * FROM job WHERE chain_key = ? AND state = 'queued' AND namespace = ? AND hold = 0 \
                           AND (lane_hint IS NULL OR lane_hint = ?) AND valid_until < ? AND uid > ? ORDER BY uid LIMIT ?")
            .bind(chain_key).bind(namespace).bind(lane).bind(now).bind(after).bind(limit).fetch_all(&self.pool).await?)
    }

    async fn lane_live(&self, namespace: &str, chain_key: &str, lane: &str) -> Result<Vec<JobRow>> {
        Ok(sqlx::query_as(
            "SELECT * FROM job WHERE chain_key = ? AND lane_label = ? AND namespace = ? \
                           AND state IN ('leased', 'signed', 'broadcast') ORDER BY uid",
        )
        .bind(chain_key)
        .bind(lane)
        .bind(namespace)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn job_by_origin(&self, namespace: &str, o: &Origin) -> Result<Option<JobRow>> {
        Ok(sqlx::query_as("SELECT * FROM job WHERE namespace = ? AND origin_scope = ? AND origin_producer = ? AND origin_key = ? \
                           ORDER BY generation DESC LIMIT 1")
            .bind(namespace).bind(&o.scope).bind(&o.producer).bind(&o.key).fetch_optional(&self.pool).await?)
    }

    async fn journal_send(
        &self,
        j: &NewJob,
        parent: Option<i64>,
        lane: &str,
        nonce: i64,
        hash: &str,
        now: i64,
    ) -> Result<Option<i64>> {
        let mut tx = self.begin().await?;
        if let Some(p) = parent {
            let s: Option<String> = sqlx::query_scalar("SELECT state FROM job WHERE uid = ?")
                .bind(p)
                .fetch_optional(&mut *tx)
                .await?;
            if s.as_deref() != Some(Leased.as_str()) {
                return Ok(None);
            }
        }
        let known: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM lane WHERE chain_key = ? AND label = ?")
                .bind(&j.chain_key)
                .bind(lane)
                .fetch_optional(&mut *tx)
                .await?;
        if known.is_none() {
            return Err(StoreError::Invalid(format!(
                "lane {}/{lane} is not in the store",
                j.chain_key
            )));
        }
        let uid = next(&mut tx, "job").await?;
        sqlx::query("INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, generation, client_ref, chain_key, \
               kind, digest, payload, payload_hash, valid_until, valid_until_block, lane_hint, bus_scope, private_window_secs, \
               state, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)")
            .bind(uid).bind(&j.namespace).bind(&j.origin.scope).bind(&j.origin.producer).bind(&j.origin.key)
            .bind(j.origin.generation).bind(&j.client_ref).bind(&j.chain_key).bind(&j.kind)
            .bind(j.digest.map(|d| d.to_vec())).bind(&j.payload).bind(&j.payload_hash[..]).bind(j.valid_until)
            .bind(j.valid_until_block.map(|b| b.to_vec())).bind(&j.lane_hint).bind(&j.bus_scope).bind(j.private_window_secs).bind(now).bind(now)
            .execute(&mut *tx).await?;
        event(&mut tx, uid, None, now).await?;
        // the row's own `queued -> leased -> signed`, each an edge of the table with its event
        sqlx::query(
            "UPDATE job SET state = 'leased', lane_label = ?, updated_at = ? WHERE uid = ?",
        )
        .bind(lane)
        .bind(now)
        .bind(uid)
        .execute(&mut *tx)
        .await?;
        event(&mut tx, uid, None, now).await?;
        sqlx::query("UPDATE job SET state = 'signed', outer_nonce = ?, tx_hash = ?, attempt_count = attempt_count + 1, updated_at = ? WHERE uid = ?")
            .bind(nonce).bind(hash).bind(now).bind(uid).execute(&mut *tx).await?;
        event(&mut tx, uid, None, now).await?;
        sqlx::query("UPDATE lane SET journal_max = MAX(COALESCE(journal_max, ?1), ?1) WHERE chain_key = ?2 AND label = ?3")
            .bind(nonce).bind(&j.chain_key).bind(lane).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Some(uid))
    }

    async fn keep_nonce_tx(
        &self,
        chain_key: &str,
        lane: &str,
        nonce: i64,
        hash: &str,
        kind: &str,
        job_uid: i64,
        why: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.begin().await?;
        nonce_tx_in(&mut tx, chain_key, lane, nonce, hash, kind, job_uid).await?;
        if why.is_some() {
            sqlx::query("UPDATE job SET last_error = ? WHERE uid = ?")
                .bind(why)
                .bind(job_uid)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn drop_nonce_txs(&self, chain_key: &str, lane: &str, below: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM pool_nonce_tx WHERE chain_key = ? AND lane_label = ? AND outer_nonce < ? \
             AND NOT EXISTS (SELECT 1 FROM job WHERE uid = pool_nonce_tx.job_uid \
               AND outer_nonce = pool_nonce_tx.outer_nonce AND state IN ('signed', 'broadcast'))",
        )
        .bind(chain_key)
        .bind(lane)
        .bind(below)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn nonce_txs(&self, chain_key: &str, lane: &str, nonce: i64) -> Result<Vec<NonceTx>> {
        Ok(sqlx::query_as(
            "SELECT tx_hash, kind, job_uid, restore_epoch FROM pool_nonce_tx \
             WHERE chain_key = ? AND lane_label = ? AND outer_nonce = ? ORDER BY rowid",
        )
        .bind(chain_key)
        .bind(lane)
        .bind(nonce)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn sends(&self, chain_key: &str, client_ref: &str) -> Result<Vec<JobRow>> {
        Ok(sqlx::query_as(
            "SELECT * FROM job WHERE chain_key = ? AND namespace = ? AND client_ref = ? ORDER BY uid",
        )
        .bind(chain_key)
        .bind(crate::submit::OWN_NAMESPACE)
        .bind(client_ref)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn bump_journal_max(&self, chain_key: &str, lane: &str, nonce: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE lane SET journal_max = MAX(COALESCE(journal_max, ?1), ?1) \
                             WHERE chain_key = ?2 AND label = ?3",
        )
        .bind(nonce)
        .bind(chain_key)
        .bind(lane)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Invalid(format!(
                "lane {chain_key}/{lane} is not in the store"
            )));
        }
        tx.commit().await?;
        Ok(())
    }

    async fn hold_auditor(
        &self,
        chain_key: &str,
        job_id: i64,
        held: &AuditorHold,
        now_ms: i64,
    ) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO auditor_hold (chain_key, job_id, token, pending, proposer, held_at) VALUES (?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (chain_key, job_id) DO UPDATE SET token = excluded.token, pending = excluded.pending, \
                     proposer = excluded.proposer, held_at = excluded.held_at")
            .bind(chain_key).bind(job_id).bind(&held.token).bind(&held.pending).bind(&held.proposer).bind(now_ms)
            .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn auditor_hold(&self, chain_key: &str, job_id: i64) -> Result<Option<AuditorHold>> {
        Ok(sqlx::query_as(
            "SELECT token, pending, proposer FROM auditor_hold WHERE chain_key = ? AND job_id = ?",
        )
        .bind(chain_key)
        .bind(job_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn index_auditors(
        &self,
        chain_key: &str,
        from: i64,
        to: i64,
        rows: &[(Vec<u8>, AuditorRows)],
    ) -> Result<()> {
        let mut tx = self.begin().await?;
        for (contract, r) in rows {
            // a gap (`from` past the last block read) starts the line again: what lies before it is not known to be complete
            sqlx::query("INSERT INTO auditor_line (chain_key, contract, from_block, to_block) VALUES (?, ?, ?, ?) \
                         ON CONFLICT (chain_key, contract) DO UPDATE SET to_block = excluded.to_block, from_block = \
                         CASE WHEN excluded.from_block > to_block + 1 THEN excluded.from_block \
                         ELSE min(from_block, excluded.from_block) END")
                .bind(chain_key).bind(contract).bind(from).bind(to).execute(&mut *tx).await?;
            // the range's blocks are read again; what lies below the line (before a gap) is no longer answered
            for table in ["auditor_event", "auditor_entry", "second_auditor_entry"] {
                sqlx::query(AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE chain_key = ?1 AND contract = ?2 AND (block >= ?3 OR block < \
                     (SELECT from_block FROM auditor_line WHERE chain_key = ?1 AND contract = ?2))"
                )))
                .bind(chain_key)
                .bind(contract)
                .bind(from)
                .execute(&mut *tx)
                .await?;
            }
            for (block, log, c) in &r.changes {
                let (kind, subject, value, eta) = c.row();
                sqlx::query("INSERT INTO auditor_event (chain_key, contract, kind, subject, block, log_index, value, eta) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                    .bind(chain_key).bind(contract).bind(kind).bind(subject).bind(block).bind(log).bind(value).bind(eta)
                    .execute(&mut *tx).await?;
            }
            for e in &r.entries {
                sqlx::query("INSERT INTO auditor_entry (chain_key, contract, auditor, block, log_index, entry_ref, shared, \
                             auditor_check, epoch, recorded) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                    .bind(chain_key).bind(contract).bind(&e.auditor).bind(e.block).bind(e.log_index).bind(&e.entry_ref)
                    .bind(e.shared).bind(e.auditor_check).bind(e.epoch).bind(e.recorded)
                    .execute(&mut *tx).await?;
            }
            for e in &r.second {
                sqlx::query("INSERT INTO second_auditor_entry (chain_key, contract, second_auditor, block, log_index, \
                             entry_ref, idx, state_copy, pool, legs, form) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                    .bind(chain_key).bind(contract).bind(&e.second_auditor).bind(e.block).bind(e.log_index)
                    .bind(&e.entry_ref).bind(e.idx).bind(e.state_copy).bind(e.pool).bind(e.legs).bind(e.form)
                    .execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn auditor_line(&self, chain_key: &str, contract: &[u8]) -> Result<Option<(i64, i64)>> {
        Ok(sqlx::query_as(
            "SELECT from_block, to_block FROM auditor_line WHERE chain_key = ? AND contract = ?",
        )
        .bind(chain_key)
        .bind(contract)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn auditor_subjects(
        &self,
        chain_key: &str,
        contract: &[u8],
        group: Option<u32>,
        after: &[u8],
        limit: i64,
    ) -> Result<Vec<(Vec<u8>, i64)>> {
        let (kind, value) = match group {
            None => (0, vec![1]),
            // no UA belongs to group 0: its rows are the UAs taken out of one
            Some(0) => return Err(StoreError::Invalid("group 0 has no members".into())),
            Some(g) => (1, g.to_be_bytes().to_vec()),
        };
        Ok(sqlx::query_as(
            "SELECT e.subject, e.eta FROM auditor_event e WHERE e.chain_key = ?1 AND e.contract = ?2 AND e.kind = ?3 \
             AND e.value = ?4 AND e.subject > ?5 AND NOT EXISTS (SELECT 1 FROM auditor_event n WHERE n.chain_key = ?1 \
             AND n.contract = ?2 AND n.kind = ?3 AND n.subject = e.subject AND (n.block, n.log_index) > (e.block, e.log_index)) \
             ORDER BY e.subject LIMIT ?6",
        )
        .bind(chain_key)
        .bind(contract)
        .bind(kind)
        .bind(value)
        .bind(after)
        .bind(limit.clamp(1, AUDITOR_PAGE))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn auditor_entries(
        &self,
        chain_key: &str,
        contract: &[u8],
        auditor: &[u8],
        after: (i64, i64),
        limit: i64,
    ) -> Result<Vec<AuditorEntry>> {
        Ok(sqlx::query_as(
            "SELECT auditor, block, log_index, entry_ref, shared, auditor_check, epoch, recorded FROM auditor_entry \
             WHERE chain_key = ? AND contract = ? AND auditor = ? AND (block, log_index) > (?, ?) \
             ORDER BY block, log_index LIMIT ?",
        )
        .bind(chain_key)
        .bind(contract)
        .bind(auditor)
        .bind(after.0)
        .bind(after.1)
        .bind(limit.clamp(1, AUDITOR_PAGE))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn second_auditor_entries(
        &self,
        chain_key: &str,
        contract: &[u8],
        second_auditor: &[u8],
        after: (i64, i64),
        limit: i64,
    ) -> Result<Vec<SecondAuditorEntry>> {
        Ok(sqlx::query_as(
            "SELECT second_auditor, block, log_index, entry_ref, idx, state_copy, pool, legs, form FROM second_auditor_entry \
             WHERE chain_key = ? AND contract = ? AND second_auditor = ? AND (block, log_index) > (?, ?) \
             ORDER BY block, log_index LIMIT ?",
        )
        .bind(chain_key)
        .bind(contract)
        .bind(second_auditor)
        .bind(after.0)
        .bind(after.1)
        .bind(limit.clamp(1, AUDITOR_PAGE))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn release_auditor(&self, chain_key: &str, job_id: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query("DELETE FROM auditor_hold WHERE chain_key = ? AND job_id = ?")
            .bind(chain_key)
            .bind(job_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn purge(
        &self,
        now_ms: i64,
        job_retention_secs: i64,
        feed_retention_secs: i64,
    ) -> Result<u64> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM job WHERE state NOT IN {LIVE_SQL} AND updated_at < ? AND valid_until < ?"
        )))
        .bind(now_ms.saturating_sub(job_retention_secs.saturating_mul(1000)))
        .bind(now_ms / 1000 - 86_400)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let feed = now_ms.saturating_sub(feed_retention_secs.saturating_mul(1000));
        for table in FEEDS {
            // R93: the floor (highest purged seq) tells `410 CURSOR_EXPIRED` from "nothing new"; it never falls.
            sqlx::query(AssertSqlSafe(format!(
                "UPDATE meta SET value = CAST(MAX(CAST(value AS INTEGER), \
                   COALESCE((SELECT max(seq) FROM {table} WHERE at < ?1), 0)) AS TEXT) WHERE name = '{table}_floor'")))
                .bind(feed).execute(&mut *tx).await?;
            sqlx::query(AssertSqlSafe(format!("DELETE FROM {table} WHERE at < ?")))
                .bind(feed)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(n)
    }

    async fn purge_floor(&self, feed: &str) -> Result<i64> {
        if !FEEDS.contains(&feed) {
            return Err(StoreError::Invalid(format!("unknown feed {feed}")));
        }
        Ok(
            sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM meta WHERE name = ?")
                .bind(format!("{feed}_floor"))
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn check_owner(&self) -> Result<()> {
        let held =
            std::fs::metadata(&self.lock_path).is_ok_and(|m| (m.dev(), m.ino()) == self.lock_id);
        if !held {
            return Err(StoreError::Owned(format!(
                "{}: the lock file was removed or replaced",
                self.lock_path.display()
            )));
        }
        let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM store_owner WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        if epoch != self.id.epoch {
            return Err(StoreError::NotOwner);
        }
        Ok(())
    }

    async fn append_audit(&self, entry: &AuditEntry, now_ms: i64) -> Result<AuditRow> {
        let mut tx = self.begin().await?;
        let row = audit_in(&mut tx, entry, now_ms).await?;
        tx.commit().await?;
        Ok(row)
    }

    async fn audit_log(&self) -> Result<Vec<AuditRow>> {
        Ok(sqlx::query_as("SELECT * FROM audit_log ORDER BY seq")
            .fetch_all(&self.pool)
            .await?)
    }

    async fn mark_restored(&self, entry: &AuditEntry, now_ms: i64) -> Result<i64> {
        let mut tx = self.begin().await?;
        let v: String = sqlx::query_scalar(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE name = 'restore_epoch' RETURNING value")
            .fetch_one(&mut *tx).await?;
        let n: i64 = v
            .parse()
            .map_err(|_| StoreError::Invalid(format!("meta restore_epoch {v}")))?;
        // A pre-restore process can never share an epoch with the post-restore owner (the epoch rewound with
        // the restore): jump past every counter value a stale process could hold.
        sqlx::query("UPDATE store_owner SET epoch = MAX(epoch + 1, ?) WHERE id = 1")
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
        let e = AuditEntry {
            before: Some(format!("{{\"restore_epoch\":{}}}", n - 1)),
            after: Some(format!("{{\"restore_epoch\":{n}}}")),
            ..entry.clone()
        };
        audit_in(&mut tx, &e, now_ms).await?;
        tx.commit().await?;
        Ok(n)
    }

    async fn load_config(&self) -> Result<ConfigSet> {
        let p = &self.pool;
        let mut namespaces: Vec<NamespaceRow> = sqlx::query_as::<_, (String, String, bool, i64, i64)>(
            "SELECT name, state, allow_call, max_live_jobs, pool_work_per_minute FROM namespace ORDER BY name",
        )
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|(name, state, allow_call, max_live_jobs, pool_work_per_minute)| NamespaceRow {
            name,
            state,
            allow_call,
            max_live_jobs,
            pool_work_per_minute,
            chains: vec![],
        })
        .collect();
        let grants: Vec<(String, String)> = sqlx::query_as(
            "SELECT namespace, chain_key FROM namespace_chain ORDER BY namespace, chain_key",
        )
        .fetch_all(p)
        .await?;
        for (ns, chain) in grants {
            if let Some(n) = namespaces.iter_mut().find(|n| n.name == ns) {
                n.chains.push(chain);
            }
        }
        Ok(ConfigSet {
            chains: sqlx::query_as("SELECT * FROM chain ORDER BY chain_key")
                .fetch_all(p)
                .await?,
            tokens: sqlx::query_as("SELECT * FROM token ORDER BY chain_key, address")
                .fetch_all(p)
                .await?,
            lanes: sqlx::query_as("SELECT * FROM lane ORDER BY chain_key, label")
                .fetch_all(p)
                .await?,
            namespaces,
            peers: sqlx::query_as("SELECT * FROM mesh_peer ORDER BY name")
                .fetch_all(p)
                .await?,
            policy: sqlx::query_as(
                "SELECT * FROM mesh_policy ORDER BY chain_key, contract, selector",
            )
            .fetch_all(p)
            .await?,
        })
    }

    async fn import(&self, set: &ConfigSet, now_ms: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let now = now_ms;
        for c in &set.chains {
            sqlx::query("INSERT INTO chain (chain_key, family, state, profile, finality_mode, finality_depth, \
                           finality_quorum, fee_recipient, poll_ms, stuck_after_secs, max_gas_per_tx, max_fee_cap_gwei, \
                           max_index_lag, breaker, dex, gossip, exclusive_ms, pool_max_valid_for_secs, updated_at) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(&c.chain_key).bind(&c.family).bind(&c.state).bind(&c.profile).bind(&c.finality_mode)
                .bind(c.finality_depth).bind(c.finality_quorum).bind(&c.fee_recipient).bind(c.poll_ms)
                .bind(c.stuck_after_secs).bind(c.max_gas_per_tx).bind(c.max_fee_cap_gwei).bind(c.max_index_lag)
                .bind(&c.breaker).bind(&c.dex).bind(c.gossip).bind(c.exclusive_ms).bind(c.pool_max_valid_for_secs).bind(now)
                .execute(&mut *tx).await?;
            audit_in(&mut tx, &boot_audit(c.label(), c), now).await?;
        }
        for t in &set.tokens {
            sqlx::query(
                "INSERT INTO token (chain_key, address, decimals, active) VALUES (?, ?, ?, ?)",
            )
            .bind(&t.chain_key)
            .bind(&t.address)
            .bind(t.decimals)
            .bind(t.active)
            .execute(&mut *tx)
            .await?;
            audit_in(&mut tx, &boot_audit(t.label(), t), now).await?;
        }
        for l in &set.lanes {
            sqlx::query("INSERT INTO lane (chain_key, label, account_index) VALUES (?, ?, ?)")
                .bind(&l.chain_key)
                .bind(&l.label)
                .bind(l.account_index)
                .execute(&mut *tx)
                .await?;
            audit_in(&mut tx, &boot_audit(l.label(), l), now).await?;
        }
        for n in &set.namespaces {
            sqlx::query("INSERT INTO namespace (name, state, allow_call, max_live_jobs, pool_work_per_minute, created_at, updated_at) \
                         VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(&n.name).bind(&n.state).bind(n.allow_call).bind(n.max_live_jobs).bind(n.pool_work_per_minute).bind(now).bind(now)
                .execute(&mut *tx).await?;
            for c in &n.chains {
                sqlx::query("INSERT INTO namespace_chain (namespace, chain_key) VALUES (?, ?)")
                    .bind(&n.name)
                    .bind(c)
                    .execute(&mut *tx)
                    .await?;
            }
            audit_in(&mut tx, &boot_audit(n.label(), n), now).await?;
        }
        for p in &set.peers {
            sqlx::query("INSERT INTO mesh_peer (name, url, spki_sha256, class, chains, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
                .bind(&p.name).bind(&p.url).bind(&p.spki_sha256).bind(&p.class).bind(&p.chains).bind(now)
                .execute(&mut *tx).await?;
            audit_in(&mut tx, &boot_audit(p.label(), p), now).await?;
        }
        for p in &set.policy {
            sqlx::query("INSERT INTO mesh_policy (chain_key, contract, selector, support, submit, pool_visibility, \
                           min_fee, fee_recipient_allow, gossip, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(&p.chain_key).bind(&p.contract).bind(&p.selector).bind(&p.support).bind(p.submit)
                .bind(&p.pool_visibility).bind(&p.min_fee).bind(&p.fee_recipient_allow).bind(p.gossip).bind(now)
                .execute(&mut *tx).await?;
            audit_in(&mut tx, &boot_audit(p.label(), p), now).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
