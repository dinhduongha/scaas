//! Bộ test hợp đồng của store (NI §16.1, A1.4). P1: SQLite trong process. P1b chạy lại cùng các ca trên
//! PostgreSQL/MySQL (docker, `--ignored`).
use super::sqlite::SqliteStore;
use super::*;

const LANE: &str = "0x00000000000000000000000000000000000000aa";
const CHAIN: &str = "evm:22779";

/// A store directory of its own, removed on drop (review F15). `url` names a file that does not exist yet.
struct Tmp {
    dir: std::path::PathBuf,
    url: String,
}

impl Tmp {
    fn db(&self) -> std::path::PathBuf {
        self.dir.join("node.db")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) async fn scratch() -> (impl Drop, SqliteStore) {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "test").await.unwrap();
    (t, s)
}

fn tmp() -> Tmp {
    let dir = std::env::temp_dir().join(format!(
        "scaas-store-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}", dir.join("node.db").display());
    Tmp { dir, url }
}

fn chain(key: &str) -> ChainRow {
    ChainRow {
        chain_key: key.into(),
        family: "evm".into(),
        state: "active".into(),
        profile: "private".into(),
        finality_mode: "depth".into(),
        finality_depth: 1,
        finality_quorum: 1,
        fee_recipient: None,
        poll_ms: 1000,
        stuck_after_secs: 60,
        max_gas_per_tx: 3_000_000,
        max_fee_cap_gwei: 500,
        max_index_lag: 100,
        breaker: "{}".into(),
        dex: None,
        gossip: false,
        exclusive_ms: 7000,
        pool_max_valid_for_secs: 2_592_000,
    }
}

fn base_set() -> ConfigSet {
    ConfigSet {
        chains: vec![chain(CHAIN), chain("evm:100")],
        tokens: vec![TokenRow {
            chain_key: CHAIN.into(),
            address: "0xAB".into(),
            decimals: 6,
            active: true,
        }],
        lanes: vec![
            LaneRow {
                chain_key: CHAIN.into(),
                label: LANE.into(),
                account_index: 0,
                journal_max: None,
            },
            LaneRow {
                chain_key: CHAIN.into(),
                label: "0xBB".into(),
                account_index: 1,
                journal_max: None,
            },
        ],
        namespaces: vec![NamespaceRow {
            name: "external-pull".into(),
            state: "active".into(),
            allow_call: true,
            max_live_jobs: 10_000,
            pool_work_per_minute: 6,
            chains: vec![CHAIN.into()],
        }],
        peers: vec![],
        policy: vec![],
    }
}

async fn open_seeded(url: &str) -> SqliteStore {
    let s = SqliteStore::create(url, "test").await.unwrap();
    bootstrap(&s, &base_set(), 1).await.unwrap();
    s
}

fn new_job(key: &str, digest: u8) -> NewJob {
    NewJob {
        namespace: "external-pull".into(),
        origin: Origin {
            scope: "db:1".into(),
            producer: "blockchain.payment.request".into(),
            key: key.into(),
            generation: 0,
        },
        client_ref: Some(format!("external-pull:{key}")),
        chain_key: CHAIN.into(),
        kind: "metatx".into(),
        digest: Some([digest; 32]),
        payload: br#"{"token":"0x"}"#.to_vec(),
        payload_hash: [digest; 32],
        valid_until: 4_000_000_000,
        valid_until_block: None,
        lane_hint: None,
        bus_scope: "restricted".into(),
        private_window_secs: 120,
    }
}

async fn created(s: &dyn Backend, j: &NewJob) -> JobRow {
    match s.accept(j, 10).await.unwrap() {
        Accept::Created(r) => r,
        other => panic!("expected Created, got {other:?}"),
    }
}

fn lease(lane: &str) -> Fields {
    Fields {
        lane_label: Some(lane.into()),
        claim_block: Some(7),
        ..Default::default()
    }
}

fn signed(nonce: i64, hash: &str) -> Fields {
    Fields {
        outer_nonce: Some(nonce),
        tx_hash: Some(hash.into()),
        ..Default::default()
    }
}

async fn leased_job(s: &dyn Backend, key: &str, digest: u8) -> JobRow {
    let j = created(s, &new_job(key, digest)).await;
    assert!(matches!(
        s.transition(j.uid, Queued, Leased, &lease(LANE), 11)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
    j
}

// ------------------------------------------------------------------ identity, owner lock, fencing

#[tokio::test]
async fn migrations_create_identity_and_counters() {
    let t = tmp();
    let url = t.url.clone();
    let s = SqliteStore::create(&url, "test").await.unwrap();
    let id = s.identity().clone();
    assert_eq!(id.store_id.len(), 32);
    assert!(id.store_id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(id.incarnation.len(), 32);
    assert_eq!(id.epoch, 1);
    assert_eq!(id.restore_epoch, 0);
    for c in ["job", "job_event", "feed_item", "audit", "intent"] {
        assert_eq!(s.head_seq(c).await.unwrap(), 0, "{c}");
    }
    let v: String = sqlx::query_scalar("SELECT value FROM meta WHERE name = 'schema_version'")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(v, "5");
    // reserved namespaces exist (R90; `~node`, T21 L63b)
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM namespace WHERE name IN ('~gateway', '~mesh', '~dex', '~node')",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(n, 4);
}

/// The migrations of schema version 4, as a node before this one has them.
fn version_4() -> sqlx::migrate::Migrator {
    let mut old = sqlx::migrate!("migrations/sqlite");
    let first = |m: &&sqlx::migrate::Migration| m.version < 4;
    old.migrations = old.migrations.iter().filter(first).cloned().collect();
    old
}

async fn raw(db: &std::path::Path) -> sqlx::SqlitePool {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap()
}

/// Every column of every row of `job` that version 4 has.
async fn version_4_rows(pool: &sqlx::SqlitePool) -> Vec<String> {
    let cols: Vec<String> = sqlx::query_scalar(
        "SELECT 'quote(' || name || ')' FROM pragma_table_info('job') WHERE name <> 'valid_until_block' ORDER BY name",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let all = format!("SELECT {} FROM job ORDER BY uid", cols.join(" || '|' || "));
    sqlx::query_scalar(sqlx::AssertSqlSafe(all))
        .fetch_all(pool)
        .await
        .unwrap()
}

/// A store of version 4 with a job in every state (uid 1 `queued` and on), each column filled, and a tombstone; its rows.
async fn filled_version_4(db: &std::path::Path) -> Vec<String> {
    let pool = raw(db).await;
    version_4().run(&pool).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO namespace (name, state, created_at, updated_at) VALUES ('external-pull', 'active', 1, 1);
         UPDATE seq_counter SET value = 99 WHERE name = 'job';
         INSERT INTO chain (chain_key, family, state, finality_mode, finality_depth, finality_quorum, poll_ms,
           stuck_after_secs, max_gas_per_tx, max_fee_cap_gwei, max_index_lag, breaker, updated_at)
           VALUES ('evm:22779', 'evm', 'active', 'depth', 1, 1, 1, 1, 1, 1, 1, '{}', 1);
         INSERT INTO lane (chain_key, label, account_index) VALUES ('evm:22779', 'h0', 0);
         INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, chain_key, kind, valid_until, state,
           created_at, updated_at) VALUES (99, 'external-pull', 's', 'p', 'gone', '', 'tombstone', 5, 'cancelled', 6, 7)",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (i, state) in State::ALL.iter().enumerate() {
        let kind = ["metatx", "call", "signed_op"][i % 3];
        sqlx::query(
            "INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, generation, client_ref, chain_key, kind, \
               digest, payload, payload_hash, valid_until, lane_hint, bus_scope, private_window_secs, published_at, hold, state, \
               lane_label, outer_nonce, tx_hash, claim_block, attempt_count, last_error, last_seq, created_at, updated_at) \
             VALUES (?1 + 1, 'external-pull', 's', 'p', 'k' || ?1, ?1, 'r' || ?1, 'evm:22779', ?2, ?3, x'7b7d', ?4, 40 + ?1, \
               'h' || ?1, 'open', 60 + ?1, 70 + ?1, ?1 % 2, ?5, 'l' || ?1, 80 + ?1, 't' || ?1, 90 + ?1, ?1, 'e' || ?1, \
               100 + ?1, 110 + ?1, 120 + ?1)",
        )
        .bind(i as i64)
        .bind(kind)
        .bind((kind != "call").then(|| vec![i as u8; 32]))
        .bind(vec![0xee_u8; 32])
        .bind(state.as_str())
        .execute(&pool)
        .await
        .unwrap();
    }
    let rows = version_4_rows(&pool).await;
    assert_eq!(rows.len(), State::ALL.len() + 1);
    pool.close().await;
    rows
}

/// NODE-STO-0011: schema version 5 on a store of version 4 that holds jobs in every state: each row reads back unchanged, without a
/// block bound, the settings at their defaults, `job`'s indexes there again and the queue order's beside them; a second start
/// changes nothing, the open jobs go on from their state, and a node of version 4 refuses the store.
#[tokio::test]
async fn migration_on_a_populated_store_keeps_rows() {
    let t = tmp();
    let before = filled_version_4(&t.db()).await;
    for start in 1..=2 {
        let s = SqliteStore::open(&t.url, "test").await.unwrap();
        assert_eq!(version_4_rows(&s.pool).await, before, "start {start}");
        let bounds: i64 =
            sqlx::query_scalar("SELECT count(*) FROM job WHERE valid_until_block IS NOT NULL")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!((bounds, s.identity().epoch), (0, start));
        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'job' AND sql IS NOT NULL ORDER BY name",
        )
        .fetch_all(&s.pool)
        .await
        .unwrap();
        let want = ["job_journal", "job_live_digest", "job_queue", "job_sched"];
        assert_eq!(indexes, want);
        let c = s.load_config().await.unwrap();
        assert_eq!(c.chains[0].pool_max_valid_for_secs, 2_592_000);
        assert!(c.namespaces.iter().all(|n| n.pool_work_per_minute == 6));
    }
    let s = SqliteStore::open(&t.url, "test").await.unwrap();
    // a live digest is still taken once, and a new job goes on from the counter
    let again = s.accept(&new_job("again", 0), 10).await.unwrap();
    assert!(matches!(again, Accept::DuplicateDigest));
    assert_eq!(created(&s, &new_job("new", 77)).await.uid, 100);
    for (uid, from, to, f) in [
        (1, Queued, Leased, lease("h0")),
        (2, Leased, Queued, Fields::default()),
        (3, Signed, Broadcast, Fields::default()),
        (4, Broadcast, Mined, Fields::default()),
    ] {
        let r = s.transition(uid, from, to, &f, 200).await.unwrap();
        assert!(matches!(r, Transition::Ok { .. }), "{uid}: {r:?}");
    }
    assert!(version_4().run(&s.pool).await.is_err(), "an older node");
}

/// The migration is one transaction: cut off after any of its statements (the files as they lie on the disk then), or failed at one,
/// the store is still version 4 with every row, and the next start migrates it.
#[tokio::test]
async fn a_migration_cut_off_at_any_statement_is_made_whole_by_the_next_start() {
    let t = tmp();
    let before = filled_version_4(&t.db()).await;
    let sql = include_str!("../../migrations/sqlite/0004_pool.sql");
    let steps: Vec<&str> = sql.split_inclusive(";\n").collect();
    assert!(steps.len() > 10, "{}", steps.len());
    let copy = |from: &std::path::Path, to: &std::path::Path| {
        for end in ["", "-wal"] {
            let of = |p: &std::path::Path| format!("{}{end}", p.display());
            if std::path::Path::new(&of(from)).exists() {
                std::fs::copy(of(from), of(to)).unwrap();
            }
        }
    };
    for n in 1..=steps.len() {
        let (live, cut) = (tmp(), tmp());
        copy(&t.db(), &live.db());
        let pool = raw(&live.db()).await;
        // pages of the open transaction go to the disk at once
        sqlx::raw_sql("PRAGMA cache_size = 1")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let some = steps[..n].concat();
        sqlx::raw_sql(sqlx::AssertSqlSafe(some))
            .execute(&mut *tx)
            .await
            .unwrap();
        copy(&live.db(), &cut.db());
        drop(tx);
        let s = SqliteStore::open(&cut.url, "test").await.unwrap();
        assert_eq!(version_4_rows(&s.pool).await, before, "cut after {n}");
        s.job(1).await.unwrap().unwrap();
    }
    // failed at a late statement, by the node's own start: a table of that name is there already
    let pool = raw(&t.db()).await;
    sqlx::raw_sql("CREATE TABLE pool_nonce_tx (x)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(SqliteStore::open(&t.url, "test").await.is_err());
    let pool = raw(&t.db()).await;
    let v: String = sqlx::query_scalar("SELECT value FROM meta WHERE name = 'schema_version'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (v.as_str(), version_4_rows(&pool).await),
        ("4", before.clone())
    );
    sqlx::raw_sql("DROP TABLE pool_nonce_tx")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let s = SqliteStore::open(&t.url, "test").await.unwrap();
    assert_eq!(version_4_rows(&s.pool).await, before);
}

/// NODE-STO-0011: a block bound is a `uint256`: one at 2^63 and one above 2^64 are stored, read back and compared as numbers.
#[tokio::test]
async fn block_bound_2_pow_63_and_above_2_pow_64_stored_and_compared() {
    let (_t, s) = scratch().await;
    bootstrap(&s, &base_set(), 1).await.unwrap();
    let be = |n: u128| {
        let mut b = [0u8; 32];
        b[16..].copy_from_slice(&n.to_be_bytes());
        b
    };
    let bounds = [255, 256, (1 << 63) - 1, 1 << 63, (1 << 64) + 1].map(be);
    for (i, b) in bounds.iter().enumerate() {
        let j = NewJob {
            valid_until_block: Some(*b),
            ..new_job(&format!("b{i}"), i as u8 + 1)
        };
        let uid = created(&s, &j).await.uid;
        let row = s.job(uid).await.unwrap().unwrap();
        assert_eq!(row.valid_until_block.as_deref(), Some(&b[..]));
    }
    created(&s, &new_job("none", 9)).await;
    for (head, open) in [
        (0, 5),
        (255, 4),
        ((1 << 63) - 1, 2),
        (1 << 63, 1),
        (1 << 64, 1),
    ] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM job WHERE valid_until_block > ?")
            .bind(be(head).to_vec())
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, open, "head {head}");
    }
}

/// NODE-STO-0011: one live claim per chain, token, class and key, by the table's own key.
#[tokio::test]
async fn claim_second_insert_refused_by_constraint() {
    let (_t, s) = scratch().await;
    let claim = |chain: &'static str, token: &'static str, class: &'static str, key: u8| {
        sqlx::query("INSERT INTO pool_spend_claim (chain_key, token, class, claim_key, job_uid) VALUES (?, ?, ?, ?, 1)")
            .bind(chain)
            .bind(token)
            .bind(class)
            .bind(vec![key; 32])
            .execute(&s.pool)
    };
    claim(CHAIN, "0xa", "first_spend", 1).await.unwrap();
    let again = claim(CHAIN, "0xa", "first_spend", 1).await.unwrap_err();
    let again = again.as_database_error().unwrap();
    assert!(again.is_unique_violation(), "{again}");
    // controls: another class, key, token or chain is another claim; a class of no operation is refused
    claim(CHAIN, "0xa", "link", 1).await.unwrap();
    claim(CHAIN, "0xa", "first_spend", 2).await.unwrap();
    claim(CHAIN, "0xb", "first_spend", 1).await.unwrap();
    claim("evm:1", "0xa", "first_spend", 1).await.unwrap();
    assert!(claim(CHAIN, "0xa", "other", 1).await.is_err());
}

/// NODE-STO-0011: a nonce keeps every hash it can settle by, with its kind and the store's restore epoch; one kept again is the same
/// row.
#[tokio::test]
async fn nonce_tx_rows_keep_every_hash_and_kind() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "test").await.unwrap();
    for (hash, kind) in [
        ("0x01", "operation"),
        ("0x02", "operation"),
        ("0x01", "gap_filler"),
    ] {
        s.keep_nonce_tx(CHAIN, LANE, 7, hash, kind, 3)
            .await
            .unwrap();
    }
    s.keep_nonce_tx(CHAIN, LANE, 8, "0x01", "operation", 4)
        .await
        .unwrap();
    s.mark_restored(&audit("restore"), 5).await.unwrap();
    // the restore ends this owner; the node opens the store again
    drop(s);
    let s = SqliteStore::open(&t.url, "test").await.unwrap();
    s.keep_nonce_tx(CHAIN, LANE, 7, "0x03", "gap_filler", 3)
        .await
        .unwrap();
    let row = |h: &str, kind: &str, restore_epoch| NonceTx {
        tx_hash: h.into(),
        kind: kind.into(),
        job_uid: 3,
        restore_epoch,
    };
    assert_eq!(
        s.nonce_txs(CHAIN, LANE, 7).await.unwrap(),
        [
            row("0x01", "operation", 0),
            row("0x02", "operation", 0),
            row("0x03", "gap_filler", 1)
        ]
    );
    assert!(s
        .keep_nonce_tx(CHAIN, LANE, 7, "0x04", "other", 3)
        .await
        .is_err());
    // the feeds' retention takes none of them
    s.purge(i64::MAX / 2, 0, 0).await.unwrap();
    assert_eq!(s.nonce_txs(CHAIN, LANE, 7).await.unwrap().len(), 3);
}

/// store.md, the doors' rows: `ua_metatx` carries its digest, `pqz_call` has none; the table refuses either the other way.
#[tokio::test]
async fn ua_metatx_row_inserted_with_its_digest_refused_without() {
    let (_t, s) = scratch().await;
    bootstrap(&s, &base_set(), 1).await.unwrap();
    for (n, (kind, digest, ok)) in [
        ("ua_metatx", true, true),
        ("ua_metatx", false, false),
        ("pqz_call", false, true),
        ("pqz_call", true, false),
    ]
    .into_iter()
    .enumerate()
    {
        let j = NewJob {
            kind: kind.into(),
            digest: digest.then_some([n as u8 + 1; 32]),
            ..new_job(&format!("k{n}"), n as u8 + 1)
        };
        let got = s.accept(&j, 10).await;
        assert_eq!(
            matches!(got, Ok(Accept::Created(_))),
            ok,
            "{kind} {digest}: {got:?}"
        );
    }
}

/// NODE-STO-0003, the pool's settings: the defaults, `~gateway`'s row too, and the configured values imported.
#[tokio::test]
async fn pool_settings_default_and_imported() {
    let (_t, s) = scratch().await;
    let mut set = base_set();
    set.chains[0].pool_max_valid_for_secs = 86_400;
    set.namespaces[0].pool_work_per_minute = 60;
    bootstrap(&s, &set, 1).await.unwrap();
    let c = s.load_config().await.unwrap();
    let of = |k: &str| c.chains.iter().find(|c| c.chain_key == k).unwrap();
    assert_eq!(of(CHAIN).pool_max_valid_for_secs, 86_400);
    assert_eq!(of("evm:100").pool_max_valid_for_secs, 2_592_000);
    let of = |k: &str| c.namespaces.iter().find(|n| n.name == k).unwrap();
    assert_eq!(of("external-pull").pool_work_per_minute, 60);
    assert_eq!(of("~gateway").pool_work_per_minute, 6);
    // a value changed in the file later is drift, not an import
    set.namespaces[0].pool_work_per_minute = 61;
    let r = bootstrap(&s, &set, 2).await.unwrap();
    assert_eq!(r.drift, ["namespace:external-pull"]);
}

#[tokio::test]
async fn reopen_keeps_seq_and_store_id() {
    let t = tmp();
    let url = t.url.clone();
    let s = open_seeded(&url).await;
    let first = created(&s, &new_job("a", 1)).await;
    let id1 = s.identity().clone();
    let head1 = s.head_seq("job_event").await.unwrap();
    drop(s);
    let s = SqliteStore::open(&url, "test").await.unwrap();
    let id2 = s.identity().clone();
    assert_eq!(id2.store_id, id1.store_id);
    assert_ne!(
        id2.incarnation, id1.incarnation,
        "a new incarnation at every open"
    );
    assert_eq!(id2.epoch, id1.epoch + 1);
    assert_eq!(s.head_seq("job_event").await.unwrap(), head1);
    let second = created(&s, &new_job("b", 2)).await;
    assert_eq!(second.uid, first.uid + 1);
    assert_eq!(second.last_seq, Some(head1 + 1));
}

#[tokio::test]
async fn second_owner_is_refused() {
    let t = tmp();
    let url = t.url.clone();
    let _a = SqliteStore::create(&url, "a").await.unwrap();
    match SqliteStore::open(&url, "b").await {
        Err(StoreError::Owned(_)) => {}
        other => panic!("expected Owned, got {:?}", other.map(|_| ())),
    }
    assert!(open(&url, "b").await.is_err(), "through the dispatcher too");
}

#[tokio::test]
async fn stale_owner_cannot_journal() {
    let t = tmp();
    let url = t.url.clone();
    let a = open_seeded(&url).await;
    let j = leased_job(&a, "a", 1).await;
    a.drop_lock_for_test(); // the lock is lost without A noticing
    let b = SqliteStore::open(&url, "b").await.unwrap();
    assert_eq!(b.identity().epoch, a.identity().epoch + 1);
    assert!(matches!(
        a.transition(j.uid, Leased, Signed, &signed(5, "0x01"), 12)
            .await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.accept(&new_job("b", 2), 12).await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.cancel(j.uid, 12).await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.append_audit(&audit("x"), 12).await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.bump_journal_max(CHAIN, LANE, 9).await,
        Err(StoreError::NotOwner)
    ));
    let q = created(&b, &new_job("q", 3)).await;
    assert!(matches!(
        a.publish(q.uid, 12).await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.purge(i64::MAX / 2, 0, 0).await,
        Err(StoreError::NotOwner)
    ));
    let mut more = base_set();
    more.chains.push(chain("evm:7"));
    assert!(
        matches!(bootstrap(&a, &more, 12).await, Err(StoreError::NotOwner)),
        "import"
    );
    assert!(matches!(
        a.cancel_by_origin("external-pull", &new_job("z", 4).origin, 4_000_000_000, 12)
            .await,
        Err(StoreError::NotOwner)
    ));
    assert!(matches!(
        a.mark_restored(&audit("r"), 12).await,
        Err(StoreError::NotOwner)
    ));
    assert!(
        matches!(a.check_owner().await, Err(StoreError::NotOwner)),
        "the cheap A1.1 check sees it too"
    );
    b.check_owner().await.unwrap();
    assert_eq!(b.job(q.uid).await.unwrap().unwrap().published_at, None);
    assert_eq!(b.identity().restore_epoch, 0);
    assert!(b
        .load_config()
        .await
        .unwrap()
        .chains
        .iter()
        .all(|c| c.chain_key != "evm:7"));
    assert_eq!(
        b.job(j.uid).await.unwrap().unwrap().state,
        Leased,
        "nothing journaled by the stale owner"
    );
    assert_eq!(b.journal_max(CHAIN, LANE).await.unwrap(), None);
    assert!(matches!(
        b.transition(j.uid, Leased, Signed, &signed(5, "0x01"), 12)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
}

#[tokio::test]
async fn a_missing_store_is_never_created_implicitly() {
    let t = tmp();
    match SqliteStore::open(&t.url, "t").await {
        Err(StoreError::Invalid(m)) => assert!(m.contains("store init"), "{m}"),
        other => panic!("expected Invalid, got {:?}", other.map(|_| ())),
    }
    assert!(
        !t.db().exists(),
        "a typo'd or unmounted path creates nothing"
    );
    let s = SqliteStore::create(&t.url, "t").await.unwrap();
    drop(s);
    assert!(
        SqliteStore::create(&t.url, "t").await.is_err(),
        "init never reuses an existing store"
    );
    SqliteStore::open(&t.url, "t").await.unwrap();
}

#[tokio::test]
async fn the_store_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let t = tmp();
    let s = open_seeded(&t.url).await;
    created(&s, &new_job("a", 1)).await;
    let mode = |suffix: &str| {
        let p = format!("{}{suffix}", t.db().display());
        std::fs::metadata(&p)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or_else(|e| panic!("{p}: {e}"))
    };
    for suffix in ["", "-wal", "-shm", ".lock"] {
        assert_eq!(mode(suffix), 0o600, "node.db{suffix}");
    }
}

#[tokio::test]
async fn a_symlinked_path_is_the_same_store() {
    let t = tmp();
    let _a = SqliteStore::create(&t.url, "a").await.unwrap();
    std::os::unix::fs::symlink(t.db(), t.dir.join("link.db")).unwrap();
    let link = format!("sqlite://{}", t.dir.join("link.db").display());
    match SqliteStore::open(&link, "b").await {
        Err(StoreError::Owned(_)) => {}
        other => panic!(
            "expected Owned through the symlink, got {:?}",
            other.map(|_| ())
        ),
    }
}

#[tokio::test]
async fn a_replaced_lock_file_is_lost_ownership() {
    let t = tmp();
    let a = SqliteStore::create(&t.url, "a").await.unwrap();
    a.check_owner().await.unwrap();
    std::fs::remove_file(format!("{}.lock", t.db().display())).unwrap();
    assert!(
        matches!(a.check_owner().await, Err(StoreError::Owned(_))),
        "a second process could lock a new file"
    );
}

#[tokio::test]
async fn janitor_exits_when_fenced_out() {
    let t = tmp();
    let a = Arc::new(open_seeded(&t.url).await);
    a.drop_lock_for_test();
    let _b = SqliteStore::open(&t.url, "b").await.unwrap();
    let ms = Duration::from_millis(10);
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        janitor(a.clone() as Store, ms, ms, 1, 1),
    )
    .await
    .expect("the janitor returns instead of warning forever");
    assert!(matches!(r, Err(StoreError::NotOwner)), "{r:?}");
}

#[tokio::test]
async fn memory_and_unknown_urls_are_refused() {
    assert!(
        SqliteStore::open("sqlite::memory:", "t").await.is_err(),
        "no owner lock without a file"
    );
    assert!(open("postgres://x/y", "t").await.is_err(), "P1b");
}

// ------------------------------------------------------------------ state machine

#[test]
fn state_machine_matches_the_vector_file() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/api/transitions.json")).unwrap();
    let names = |x: &serde_json::Value| -> Vec<String> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        names(&v["states"]),
        State::ALL.map(|s| s.as_str().to_string()).to_vec()
    );
    assert_eq!(
        names(&v["live"]),
        State::LIVE.map(|s| s.as_str().to_string()).to_vec()
    );
    for from in State::ALL {
        for to in State::ALL {
            let file = v["transitions"]
                .get(from.as_str())
                .map(|t| names(t).contains(&to.as_str().to_string()));
            assert_eq!(
                allowed(from, to),
                file.unwrap_or(false),
                "{} -> {}",
                from.as_str(),
                to.as_str()
            );
            let late = v["late_noop"]
                .get(from.as_str())
                .map(|t| names(t).contains(&to.as_str().to_string()));
            assert_eq!(
                late_noop(from, to),
                late.unwrap_or(false),
                "late {} -> {}",
                from.as_str(),
                to.as_str()
            );
        }
    }
}

#[tokio::test]
async fn illegal_transitions_are_refused_and_late_noop_writes_nothing() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = created(&s, &new_job("a", 1)).await;
    assert!(matches!(
        s.transition(j.uid, Queued, Signed, &signed(1, "0x01"), 11)
            .await,
        Err(StoreError::Illegal {
            from: Queued,
            to: Signed
        })
    ));
    assert!(matches!(
        s.transition(j.uid, Dead, Queued, &Fields::default(), 11)
            .await,
        Err(StoreError::Illegal { .. })
    ));
    assert!(matches!(
        s.transition(999, Queued, Leased, &lease(LANE), 11).await,
        Err(StoreError::NotFound)
    ));
    s.transition(j.uid, Queued, Leased, &lease(LANE), 11)
        .await
        .unwrap();
    s.transition(
        j.uid,
        Leased,
        Consumed,
        &Fields {
            error: Some("landed elsewhere".into()),
            ..Default::default()
        },
        12,
    )
    .await
    .unwrap();
    let head = s.head_seq("job_event").await.unwrap();
    for to in [Mined, Reverted, Consumed] {
        assert_eq!(
            s.transition(j.uid, Consumed, to, &Fields::default(), 13)
                .await
                .unwrap(),
            Transition::Moved {
                state: Consumed,
                tx_hash: None
            },
            "LATE_NOOP"
        );
    }
    assert_eq!(
        s.head_seq("job_event").await.unwrap(),
        head,
        "late no-ops are not stored"
    );
}

#[tokio::test]
async fn only_cancel_reaches_cancelled() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = created(&s, &new_job("a", 1)).await;
    assert!(s.publish(j.uid, 11).await.unwrap());
    assert!(
        matches!(
            s.transition(j.uid, Queued, Cancelled, &Fields::default(), 12)
                .await,
            Err(StoreError::Illegal {
                from: Queued,
                to: Cancelled
            })
        ),
        "R98: published ⇒ hold + TOO_LATE"
    );
    assert_eq!(s.job(j.uid).await.unwrap().unwrap().state, Queued);
    let k = leased_job(&s, "b", 2).await;
    assert!(matches!(
        s.transition(k.uid, Leased, Cancelled, &Fields::default(), 12)
            .await,
        Err(StoreError::Illegal { .. })
    ));
    assert!(
        allowed(Queued, Cancelled) && allowed(Leased, Cancelled),
        "the pairs stay in the table (transitions.json)"
    );
}

/// A send row of the lane (PWR-0014 step 4) for store job `parent`: namespace `~node`, tied by [`sends_ref`].
fn send_row(parent: i64, nonce: i64) -> NewJob {
    NewJob {
        namespace: crate::submit::OWN_NAMESPACE.into(),
        origin: Origin {
            scope: "node".into(),
            producer: LANE.into(),
            key: format!("{nonce}:0x{nonce:064x}"),
            generation: 0,
        },
        client_ref: Some(sends_ref(parent)),
        chain_key: CHAIN.into(),
        kind: "call".into(),
        digest: None,
        payload: b"{}".to_vec(),
        payload_hash: [9; 32],
        valid_until: 4_000_000_000,
        valid_until_block: None,
        lane_hint: Some(LANE.into()),
        bus_scope: "restricted".into(),
        private_window_secs: 0,
    }
}

/// PWR-0014 step 4 (public wraps plan A7): a send row is journaled `queued -> leased -> signed` in one transaction only while
/// its job is `leased` in it, so a cancel racing a send's journal ends either `cancelled` with zero sends or the row journaled
/// and the cancel `TooLate` (the job unchanged); once every send row is settled the same cancel is accepted. A put-back marked
/// `uncounted` writes `attempt_count - 1` (six of them leave a job `queued` at 0 attempts; control: a counted one is 1), and
/// only `leased -> queued` takes the mark. The send count is the rows of the tie, read from the store.
#[tokio::test]
async fn public_wraps_sends_hold_a_cancel_and_put_backs_count_no_attempt() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    // the cancel first: cancelled, then no row is journaled
    let first = leased_job(&s, "pw-a", 0x31).await;
    assert!(matches!(
        s.cancel(first.uid, 12).await.unwrap(),
        Cancel::Cancelled(_)
    ));
    assert_eq!(
        s.journal_send(
            &send_row(first.uid, 0),
            Some(first.uid),
            LANE,
            0,
            "0xa0",
            13
        )
        .await
        .unwrap(),
        None,
        "a cancelled job journals no send"
    );
    assert!(s
        .sends(CHAIN, &sends_ref(first.uid))
        .await
        .unwrap()
        .is_empty());
    // the journal first: the cancel is TOO_LATE, the job unchanged
    let j = leased_job(&s, "pw-b", 0x32).await;
    let row = s
        .journal_send(&send_row(j.uid, 1), Some(j.uid), LANE, 1, "0xa1", 13)
        .await
        .unwrap()
        .expect("journaled while leased");
    let sent = s.job(row).await.unwrap().unwrap();
    assert_eq!(
        (sent.state, sent.outer_nonce, sent.tx_hash.as_deref()),
        (Signed, Some(1), Some("0xa1"))
    );
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(1));
    let states: Vec<String> = s
        .job_events(0, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.job_uid == row)
        .map(|e| e.state)
        .collect();
    assert_eq!(
        states,
        ["queued", "leased", "signed"],
        "each an edge of the table"
    );
    assert!(matches!(
        s.cancel(j.uid, 14).await.unwrap(),
        Cancel::TooLate {
            state: Leased,
            published: false
        }
    ));
    assert_eq!(
        s.job(j.uid).await.unwrap().unwrap().state,
        Leased,
        "unchanged"
    );
    assert_eq!(s.sends(CHAIN, &sends_ref(j.uid)).await.unwrap().len(), 1);
    // put back between sends, the send still broadcast: still TOO_LATE from `queued`
    let back = Fields {
        uncounted: true,
        ..Default::default()
    };
    s.transition(row, Signed, Broadcast, &Fields::default(), 15)
        .await
        .unwrap();
    assert!(matches!(
        s.transition(j.uid, Leased, Queued, &back, 15)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
    assert!(matches!(
        s.cancel(j.uid, 16).await.unwrap(),
        Cancel::TooLate { state: Queued, .. }
    ));
    // settled: the cancel is accepted
    s.transition(row, Broadcast, Mined, &Fields::default(), 17)
        .await
        .unwrap();
    assert!(matches!(
        s.cancel(j.uid, 18).await.unwrap(),
        Cancel::Cancelled(_)
    ));
    // six put-backs that count no attempt; control: a counted one
    let k = leased_job(&s, "pw-c", 0x33).await;
    for n in 0..6 {
        if n > 0 {
            s.transition(k.uid, Queued, Leased, &lease(LANE), 20 + n)
                .await
                .unwrap();
        }
        s.transition(k.uid, Leased, Queued, &back, 20 + n)
            .await
            .unwrap();
    }
    let k = s.job(k.uid).await.unwrap().unwrap();
    assert_eq!((k.state, k.attempt_count), (Queued, 0));
    s.transition(k.uid, Queued, Leased, &lease(LANE), 30)
        .await
        .unwrap();
    s.transition(k.uid, Leased, Queued, &Fields::default(), 31)
        .await
        .unwrap();
    assert_eq!(
        s.job(k.uid).await.unwrap().unwrap().attempt_count,
        1,
        "control"
    );
    s.transition(k.uid, Queued, Leased, &lease(LANE), 32)
        .await
        .unwrap();
    assert!(matches!(
        s.transition(k.uid, Leased, Dead, &back, 33).await,
        Err(StoreError::Invalid(_))
    ));
    // a lane the store does not know: nothing journaled
    assert!(s
        .journal_send(&send_row(k.uid, 2), Some(k.uid), "0xee", 2, "0xa2", 34)
        .await
        .is_err());
    assert_eq!(s.sends(CHAIN, &sends_ref(k.uid)).await.unwrap().len(), 0);
}

#[tokio::test]
async fn journal_fields_only_on_their_transitions() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = leased_job(&s, "a", 1).await;
    let nonce = Fields {
        outer_nonce: Some(99),
        ..Default::default()
    };
    let hash = Fields {
        tx_hash: Some("0x99".into()),
        ..Default::default()
    };
    for (to, f) in [
        (Dead, &nonce),
        (Consumed, &nonce),
        (Dead, &hash),
        (Queued, &hash),
    ] {
        assert!(
            matches!(
                s.transition(j.uid, Leased, to, f, 12).await,
                Err(StoreError::Invalid(_))
            ),
            "{to:?} {f:?}"
        );
    }
    let other_lane = Fields {
        lane_label: Some("0xBB".into()),
        ..signed(1, "0x01")
    };
    assert!(
        matches!(
            s.transition(j.uid, Leased, Signed, &other_lane, 12).await,
            Err(StoreError::Invalid(_))
        ),
        "signed by a lane that did not lease it"
    );
    assert_eq!(
        (
            s.job(j.uid).await.unwrap().unwrap().state,
            s.journal_max(CHAIN, LANE).await.unwrap()
        ),
        (Leased, None)
    );
    let own_lane = Fields {
        lane_label: Some(LANE.into()),
        ..signed(1, "0x01")
    };
    assert!(matches!(
        s.transition(j.uid, Leased, Signed, &own_lane, 12)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
    assert!(matches!(
        s.transition(j.uid, Signed, Broadcast, &nonce, 13).await,
        Err(StoreError::Invalid(_))
    ));
    s.transition(j.uid, Signed, Broadcast, &Fields::default(), 13)
        .await
        .unwrap();
    assert!(
        matches!(
            s.transition(
                j.uid,
                Broadcast,
                Broadcast,
                &Fields {
                    outer_nonce: Some(99),
                    ..signed(99, "0x02")
                },
                14
            )
            .await,
            Err(StoreError::Invalid(_))
        ),
        "a replacement keeps its nonce"
    );
    assert!(matches!(
        s.transition(
            j.uid,
            Broadcast,
            Broadcast,
            &Fields {
                tx_hash: Some("0x02".into()),
                ..Default::default()
            },
            14
        )
        .await
        .unwrap(),
        Transition::Ok { .. }
    ));
    assert_eq!(
        s.journal_max(CHAIN, LANE).await.unwrap(),
        Some(1),
        "never raised by a stray nonce"
    );
}

#[tokio::test]
async fn every_transition_writes_one_event_atomically() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = created(&s, &new_job("a", 1)).await;
    let ladder = [
        (Queued, Leased, lease(LANE)),
        (Leased, Signed, signed(4, "0x0a")),
        (Signed, Broadcast, Fields::default()),
        (
            Broadcast,
            Broadcast,
            Fields {
                tx_hash: Some("0x0b".into()),
                ..Default::default()
            },
        ),
        (Broadcast, Mined, Fields::default()),
        (Mined, Reverted, Fields::default()),
    ];
    let mut seen = vec![j.last_seq.unwrap()];
    for (from, to, f) in ladder {
        let Transition::Ok { seq } = s.transition(j.uid, from, to, &f, 20).await.unwrap() else {
            panic!("{from:?}")
        };
        let row = s.job(j.uid).await.unwrap().unwrap();
        assert_eq!(row.state, to);
        assert_eq!(row.last_seq, Some(seq));
        seen.push(seq);
    }
    let ev = s.job_events(0, 100).await.unwrap();
    assert_eq!(ev.iter().map(|e| e.seq).collect::<Vec<_>>(), seen);
    assert_eq!(
        ev.iter().map(|e| e.state.as_str()).collect::<Vec<_>>(),
        [
            "queued",
            "leased",
            "signed",
            "broadcast",
            "broadcast",
            "mined",
            "reverted"
        ]
    );
    assert_eq!(ev[2].outer_nonce, Some(4));
    assert_eq!(ev[2].signer.as_deref(), Some(LANE));
    assert_eq!(ev[4].tx_hash.as_deref(), Some("0x0b"), "replacement hash");
    let row = s.job(j.uid).await.unwrap().unwrap();
    assert_eq!(row.attempt_count, 1);
    assert_eq!(row.claim_block, Some(7));
    // a CAS that misses writes nothing
    let head = s.head_seq("job_event").await.unwrap();
    assert!(matches!(
        s.transition(j.uid, Mined, Reverted, &Fields::default(), 21)
            .await
            .unwrap(),
        Transition::Moved { .. }
    ));
    assert_eq!(s.head_seq("job_event").await.unwrap(), head);
}

#[tokio::test]
async fn requeue_clears_the_journal_fields_but_not_journal_max() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = leased_job(&s, "a", 1).await;
    s.transition(j.uid, Leased, Signed, &signed(8, "0x08"), 12)
        .await
        .unwrap();
    s.transition(
        j.uid,
        Signed,
        Queued,
        &Fields {
            error: Some("dropped".into()),
            ..Default::default()
        },
        13,
    )
    .await
    .unwrap();
    let row = s.job(j.uid).await.unwrap().unwrap();
    assert_eq!(
        (
            row.lane_label,
            row.outer_nonce,
            row.tx_hash,
            row.claim_block
        ),
        (None, None, None, None)
    );
    assert_eq!(row.last_error.as_deref(), Some("dropped"));
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(8));
}

// ------------------------------------------------------------------ tri-state transition (§9.1)

#[tokio::test]
async fn transition_tri_state() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    // Moved after a cancel: the lane must drop the work and keep its nonce.
    let j = leased_job(&s, "a", 1).await;
    assert!(matches!(
        s.cancel(j.uid, 12).await.unwrap(),
        Cancel::Cancelled(_)
    ));
    assert_eq!(
        s.transition(j.uid, Leased, Signed, &signed(3, "0x03"), 13)
            .await
            .unwrap(),
        Transition::Moved {
            state: Cancelled,
            tx_hash: None
        }
    );
    assert_eq!(
        s.journal_max(CHAIN, LANE).await.unwrap(),
        None,
        "a refused journal never bumps journal_max"
    );
    // Moved{signed, own hash} on an idempotent retry.
    let j = leased_job(&s, "b", 2).await;
    assert!(matches!(
        s.transition(j.uid, Leased, Signed, &signed(3, "0x03"), 13)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
    assert_eq!(
        s.transition(j.uid, Leased, Signed, &signed(3, "0x03"), 14)
            .await
            .unwrap(),
        Transition::Moved {
            state: Signed,
            tx_hash: Some("0x03".into())
        }
    );
    // Commit outcome unknown: the row is re-read, it is ours, the retry says so.
    let j = leased_job(&s, "c", 3).await;
    s.inject_commit_unknown();
    assert!(matches!(
        s.transition(j.uid, Leased, Signed, &signed(4, "0x04"), 15)
            .await
            .unwrap(),
        Transition::Unknown(_)
    ));
    let row = s.job(j.uid).await.unwrap().unwrap();
    assert_eq!((row.state, row.tx_hash.as_deref()), (Signed, Some("0x04")));
    assert_eq!(
        s.transition(j.uid, Leased, Signed, &signed(4, "0x04"), 16)
            .await
            .unwrap(),
        Transition::Moved {
            state: Signed,
            tx_hash: Some("0x04".into())
        }
    );
}

#[tokio::test]
async fn signed_requires_nonce_hash_and_a_known_lane() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = leased_job(&s, "a", 1).await;
    assert!(matches!(
        s.transition(j.uid, Leased, Signed, &Fields::default(), 12)
            .await,
        Err(StoreError::Invalid(_))
    ));
    let k = created(&s, &new_job("b", 2)).await;
    assert!(
        matches!(
            s.transition(k.uid, Queued, Leased, &lease("0xNOTALANE"), 12)
                .await,
            Err(StoreError::Invalid(_))
        ),
        "an unknown lane is refused at lease time, not at signed"
    );
    assert_eq!(
        s.job(k.uid).await.unwrap().unwrap().state,
        Queued,
        "rolled back"
    );
}

// ------------------------------------------------------------------ journal_max, nonces, bytes

#[tokio::test]
async fn journal_max_is_monotonic_with_out_of_order_writes() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let a = leased_job(&s, "a", 1).await;
    let b = leased_job(&s, "b", 2).await;
    s.transition(a.uid, Leased, Signed, &signed(5, "0x05"), 12)
        .await
        .unwrap();
    s.transition(b.uid, Leased, Signed, &signed(3, "0x03"), 13)
        .await
        .unwrap();
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(5));
    s.bump_journal_max(CHAIN, LANE, 4).await.unwrap();
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(5));
    s.bump_journal_max(CHAIN, LANE, 9).await.unwrap();
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(9));
    assert_eq!(
        s.journal_max(CHAIN, "0xBB").await.unwrap(),
        None,
        "per lane"
    );
    assert!(
        s.bump_journal_max(CHAIN, "0xNOPE", 1).await.is_err(),
        "unknown lane"
    );
}

/// T21 L63b: a lane's journal in flight is its `signed` and `broadcast` rows, by nonce; another lane's, a leased or a final row is not.
#[tokio::test]
async fn lane_journal_lists_the_lanes_rows_in_flight() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let a = leased_job(&s, "a", 1).await;
    let b = leased_job(&s, "b", 2).await;
    let c = leased_job(&s, "c", 3).await;
    let _leased = leased_job(&s, "d", 4).await;
    s.transition(a.uid, Leased, Signed, &signed(7, "0x07"), 12)
        .await
        .unwrap();
    s.transition(b.uid, Leased, Signed, &signed(5, "0x05"), 13)
        .await
        .unwrap();
    s.transition(b.uid, Signed, Broadcast, &Fields::default(), 14)
        .await
        .unwrap();
    s.transition(c.uid, Leased, Signed, &signed(6, "0x06"), 15)
        .await
        .unwrap();
    s.transition(c.uid, Signed, Mined, &Fields::default(), 16)
        .await
        .unwrap();
    let rows = s.lane_journal(CHAIN, LANE).await.unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.uid, r.outer_nonce, r.state))
            .collect::<Vec<_>>(),
        [(b.uid, Some(5), Broadcast), (a.uid, Some(7), Signed)]
    );
    assert!(
        s.lane_journal(CHAIN, "0xBB").await.unwrap().is_empty(),
        "per lane"
    );
}

#[tokio::test]
async fn nonces_are_i64() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let stellar = (5_000_000i64 << 32) + 7; // ledger << 32
    let j = leased_job(&s, "a", 1).await;
    s.transition(j.uid, Leased, Signed, &signed(stellar, "h1"), 12)
        .await
        .unwrap();
    assert_eq!(
        s.job(j.uid).await.unwrap().unwrap().outer_nonce,
        Some(stellar)
    );
    s.bump_journal_max(CHAIN, LANE, i64::MAX).await.unwrap();
    assert_eq!(s.journal_max(CHAIN, LANE).await.unwrap(), Some(i64::MAX));
}

#[tokio::test]
async fn keys_compare_byte_exact() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let mut set = base_set();
    set.tokens.push(TokenRow {
        chain_key: CHAIN.into(),
        address: "0xab".into(),
        decimals: 6,
        active: true,
    });
    set.lanes.push(LaneRow {
        chain_key: CHAIN.into(),
        label: "0xbb".into(),
        account_index: 2,
        journal_max: None,
    });
    let r = bootstrap(&s, &set, 2).await.unwrap();
    assert_eq!(
        r.imported,
        ["token:evm:22779/0xab", "lane:evm:22779/0xbb"],
        "'0xAB' != '0xab'"
    );
    // origin keys: hex and base58 are case-sensitive
    let a = created(&s, &new_job("3mJr7AoUXx2Wqd", 1)).await;
    let b = created(&s, &new_job("3MJR7AOUXX2WQD", 2)).await;
    assert_ne!(a.uid, b.uid);
    s.bump_journal_max(CHAIN, "0xbb", 3).await.unwrap();
    assert_eq!(s.journal_max(CHAIN, "0xBB").await.unwrap(), None);
}

// ------------------------------------------------------------------ accept: idempotency, digest, quota

#[tokio::test]
async fn idempotency_key_and_payload_hash() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = new_job("k", 1);
    let first = created(&s, &j).await;
    let head = s.head_seq("job_event").await.unwrap();
    assert_eq!(
        s.accept(&j, 11).await.unwrap(),
        Accept::Existing(first.clone()),
        "same key + same hash"
    );
    assert_eq!(
        s.head_seq("job_event").await.unwrap(),
        head,
        "a retry writes nothing"
    );
    let mut other = j.clone();
    other.payload_hash = [9; 32];
    assert_eq!(
        s.accept(&other, 11).await.unwrap(),
        Accept::IdempotencyMismatch { uid: first.uid }
    );
    // a requeue (generation + 1) while generation 0 is live
    let mut g1 = j.clone();
    g1.origin.generation = 1;
    assert_eq!(
        s.accept(&g1, 11).await.unwrap(),
        Accept::PreviousGenerationLive { uid: first.uid }
    );
    s.transition(
        first.uid,
        Queued,
        Dead,
        &Fields {
            error: Some("expired".into()),
            ..Default::default()
        },
        12,
    )
    .await
    .unwrap();
    let second = created(&s, &g1).await;
    assert_ne!(second.uid, first.uid);
    // other scope or namespace = other key
    let mut scope = j.clone();
    scope.origin.scope = "db:2".into();
    scope.digest = Some([3; 32]);
    created(&s, &scope).await;
}

#[tokio::test]
async fn accept_refuses_expired_payloads_and_stale_generations() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let mut j = new_job("x", 1);
    j.valid_until = 100;
    assert_eq!(
        s.accept(&j, 100_000).await.unwrap(),
        Accept::Expired,
        "valid_until is unix s, now is ms"
    );
    assert_eq!(s.head_seq("job").await.unwrap(), 0, "nothing written");
    let row = match s.accept(&j, 99_999).await.unwrap() {
        Accept::Created(r) => r,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        s.accept(&j, 200_000).await.unwrap(),
        Accept::Existing(row),
        "a retry of a stored job still answers"
    );
    let mut g1 = new_job("y", 2);
    g1.origin.generation = 1;
    let r1 = created(&s, &g1).await;
    s.transition(r1.uid, Queued, Dead, &Fields::default(), 12)
        .await
        .unwrap();
    let g0 = new_job("y", 3);
    assert_eq!(
        s.accept(&g0, 13).await.unwrap(),
        Accept::Superseded { uid: r1.uid },
        "generation 0 after 1"
    );
}

#[tokio::test]
async fn digest_and_payload_hash_follow_the_kind() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    for (kind, digest) in [
        ("metatx", None),
        ("signed_op", None),
        ("call", Some([5; 32])),
    ] {
        let mut j = new_job(kind, 5);
        j.kind = kind.into();
        j.digest = digest;
        assert!(
            s.accept(&j, 11).await.is_err(),
            "{kind} with digest {digest:?}"
        );
    }
    assert_eq!(s.head_seq("job").await.unwrap(), 0, "rolled back");
    let raw = |kind: &str, hash: &str| {
        format!(
        "INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, chain_key, kind, digest, payload, \
         payload_hash, valid_until, state, created_at, updated_at) VALUES (900, 'external-pull', 's', 'p', 'k', '', '{kind}', NULL, \
         {}, {hash}, 1, 'cancelled', 1, 1)", if kind == "tombstone" { "NULL" } else { "x'00'" })
    };
    assert!(
        sqlx::query(sqlx::AssertSqlSafe(raw("call", "NULL")))
            .execute(&s.pool)
            .await
            .is_err(),
        "call without payload_hash"
    );
    assert!(
        sqlx::query(sqlx::AssertSqlSafe(raw("tombstone", "zeroblob(32)")))
            .execute(&s.pool)
            .await
            .is_err(),
        "tombstone with one"
    );
    sqlx::query(sqlx::AssertSqlSafe(raw("tombstone", "NULL")))
        .execute(&s.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn cancel_by_origin_without_a_job_writes_a_tombstone() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = new_job("t", 1);
    let Cancel::Cancelled(t) = s
        .cancel_by_origin("external-pull", &j.origin, 4_000_000_000, 10)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (t.kind.as_str(), t.state, t.payload.clone()),
        ("tombstone", Cancelled, None)
    );
    // a late push of that key: created = false, state = cancelled
    assert_eq!(s.accept(&j, 11).await.unwrap(), Accept::Existing(t.clone()));
    // cancel by origin of an existing job = cancel by uid
    let k = created(&s, &new_job("u", 2)).await;
    let Cancel::Cancelled(c) = s
        .cancel_by_origin("external-pull", &new_job("u", 2).origin, 4_000_000_000, 12)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!((c.uid, c.state), (k.uid, Cancelled));
    assert!(
        matches!(
            s.cancel_by_origin("external-pull", &new_job("u", 2).origin, 4_000_000_000, 13)
                .await
                .unwrap(),
            Cancel::Cancelled(_)
        ),
        "idempotent"
    );
}

#[tokio::test]
async fn live_digest_is_unique_per_chain() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let a = created(&s, &new_job("a", 1)).await;
    let mut squat = new_job("b", 1); // other origin, same digest
    squat.payload_hash = [2; 32];
    assert_eq!(s.accept(&squat, 11).await.unwrap(), Accept::DuplicateDigest);
    let mut other_ns = squat.clone();
    other_ns.namespace = "~gateway".into();
    assert_eq!(
        s.accept(&other_ns, 11).await.unwrap(),
        Accept::DuplicateDigest,
        "across namespaces"
    );
    let mut other_chain = squat.clone();
    other_chain.chain_key = "evm:100".into();
    created(&s, &other_chain).await;
    s.transition(a.uid, Queued, Dead, &Fields::default(), 12)
        .await
        .unwrap();
    created(&s, &new_job("e", 1)).await; // a terminal row no longer holds the digest
    let mut call = new_job("c", 0);
    call.digest = None;
    call.kind = "call".into();
    created(&s, &call).await;
    let mut call2 = new_job("d", 0);
    call2.digest = None;
    call2.kind = "call".into();
    created(&s, &call2).await; // NULL digests never collide
}

#[tokio::test]
async fn unique_violations_are_classified_by_constraint_name() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = created(&s, &new_job("a", 1)).await;
    let dup = |uid: i64, key: &str, digest: Vec<u8>| {
        sqlx::query("INSERT INTO job (uid, namespace, origin_scope, origin_producer, origin_key, generation, chain_key, \
                     kind, digest, payload, payload_hash, valid_until, state, created_at, updated_at) \
                     VALUES (?, 'external-pull', 'db:1', 'blockchain.payment.request', ?, 0, 'evm:22779', 'metatx', ?, x'00', \
                     zeroblob(32), 1, 'queued', 1, 1)")
            .bind(uid).bind(key.to_string()).bind(digest)
    };
    let e = dup(100, "a", vec![7; 32])
        .execute(&s.pool)
        .await
        .unwrap_err();
    assert_eq!(sqlite::unique_constraint(&e), Some("job_origin"));
    let e = dup(101, "z", j.digest.clone().unwrap())
        .execute(&s.pool)
        .await
        .unwrap_err();
    assert_eq!(sqlite::unique_constraint(&e), Some("job_live_digest"));
    let e = dup(j.uid, "y", vec![8; 32])
        .execute(&s.pool)
        .await
        .unwrap_err();
    assert_eq!(
        sqlite::unique_constraint(&e),
        None,
        "primary key is not a classified constraint"
    );
}

#[tokio::test]
async fn quota_counts_live_jobs_of_the_namespace() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let mut set = base_set();
    set.namespaces = vec![NamespaceRow {
        name: "tiny".into(),
        state: "active".into(),
        allow_call: false,
        max_live_jobs: 1,
        pool_work_per_minute: 6,
        chains: vec![CHAIN.into()],
    }];
    bootstrap(&s, &set, 2).await.unwrap();
    let mut a = new_job("a", 1);
    a.namespace = "tiny".into();
    let row = created(&s, &a).await;
    let mut b = new_job("b", 2);
    b.namespace = "tiny".into();
    assert_eq!(s.accept(&b, 11).await.unwrap(), Accept::Quota);
    s.transition(row.uid, Queued, Dead, &Fields::default(), 12)
        .await
        .unwrap();
    created(&s, &b).await;
    let mut c = new_job("c", 3);
    c.namespace = "nobody".into();
    assert!(
        matches!(s.accept(&c, 11).await, Err(StoreError::Invalid(_))),
        "unknown namespace"
    );
}

// ------------------------------------------------------------------ lease, cancel, publication (R98)

#[tokio::test]
async fn lease_respects_hold_and_lane_hint() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let mut j = new_job("a", 1);
    j.lane_hint = Some("0xBB".into());
    let row = created(&s, &j).await;
    assert_eq!(
        s.transition(row.uid, Queued, Leased, &lease(LANE), 11)
            .await
            .unwrap(),
        Transition::Moved {
            state: Queued,
            tx_hash: None
        },
        "pinned to another lane (R102)"
    );
    assert!(matches!(
        s.transition(row.uid, Queued, Leased, &lease("0xBB"), 11)
            .await
            .unwrap(),
        Transition::Ok { .. }
    ));
    assert!(
        matches!(
            s.transition(row.uid, Queued, Leased, &Fields::default(), 11)
                .await,
            Err(StoreError::Invalid(_))
        ),
        "a lease names its lane"
    );
}

#[tokio::test]
async fn cancel_of_a_published_job_holds_it_and_is_too_late() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let j = created(&s, &new_job("a", 1)).await;
    assert!(s.publish(j.uid, 11).await.unwrap());
    assert_eq!(
        s.cancel(j.uid, 12).await.unwrap(),
        Cancel::TooLate {
            state: Queued,
            published: true
        }
    );
    let row = s.job(j.uid).await.unwrap().unwrap();
    assert!(row.hold && row.published_at == Some(11) && row.state == Queued);
    assert_eq!(
        s.transition(j.uid, Queued, Leased, &lease(LANE), 13)
            .await
            .unwrap(),
        Transition::Moved {
            state: Queued,
            tx_hash: None
        },
        "never leased by us"
    );
    // signed jobs cannot be cancelled; unknown uid
    let k = leased_job(&s, "b", 2).await;
    s.transition(k.uid, Leased, Signed, &signed(1, "0x01"), 12)
        .await
        .unwrap();
    assert_eq!(
        s.cancel(k.uid, 13).await.unwrap(),
        Cancel::TooLate {
            state: Signed,
            published: false
        }
    );
    assert!(
        !s.publish(k.uid, 13).await.unwrap(),
        "only queued jobs are published"
    );
    assert_eq!(s.cancel(999, 13).await.unwrap(), Cancel::NotFound);
}

#[tokio::test]
async fn lease_and_cancel_race_has_one_winner() {
    for _ in 0..20 {
        let t = tmp();
        let s: Store = Arc::new(open_seeded(&t.url).await);
        let j = created(s.as_ref(), &new_job("a", 1)).await;
        let (s1, s2) = (s.clone(), s.clone());
        let lease_t = tokio::spawn(async move {
            s1.transition(j.uid, Queued, Leased, &lease(LANE), 11)
                .await
                .unwrap()
        });
        let cancel_t = tokio::spawn(async move { s2.cancel(j.uid, 11).await.unwrap() });
        let (l, c) = (lease_t.await.unwrap(), cancel_t.await.unwrap());
        assert!(
            matches!(c, Cancel::Cancelled(_)),
            "never published: cancel wins from queued or leased"
        );
        let journal = s
            .transition(j.uid, Leased, Signed, &signed(1, "0x01"), 12)
            .await
            .unwrap();
        assert_eq!(
            journal,
            Transition::Moved {
                state: Cancelled,
                tx_hash: None
            },
            "lease was {l:?}"
        );
        assert_eq!(s.job(j.uid).await.unwrap().unwrap().state, Cancelled);
    }
}

// ------------------------------------------------------------------ janitor

#[tokio::test]
async fn purge_never_deletes_an_unexpired_origin() {
    let t = tmp();
    let s = open_seeded(&t.url).await;
    let day = 86_400_000i64;
    let mut old = new_job("old", 1);
    old.valid_until = 1_000; // long expired
    let a = created(&s, &old).await;
    let b = created(&s, &new_job("live", 2)).await; // valid_until far in the future
    let c = created(&s, &{
        let mut x = new_job("queued", 3);
        x.valid_until = 1_000;
        x
    })
    .await;
    for uid in [a.uid, b.uid] {
        s.transition(uid, Queued, Dead, &Fields::default(), 20)
            .await
            .unwrap();
    }
    let now = 40 * day;
    let head = s.head_seq("job_event").await.unwrap();
    assert_eq!(s.purge(now, 30 * 86_400, 7 * 86_400).await.unwrap(), 1);
    assert!(
        s.job(a.uid).await.unwrap().is_none(),
        "terminal + old + expired"
    );
    assert!(
        s.job(b.uid).await.unwrap().is_some(),
        "its payload has not expired: the key stays taken"
    );
    assert!(
        s.job(c.uid).await.unwrap().is_some(),
        "live rows are never purged"
    );
    assert!(
        s.job_events(0, 100).await.unwrap().is_empty(),
        "feed rows older than feed retention"
    );
    assert_eq!(
        s.accept(&new_job("live", 2), now).await.unwrap(),
        Accept::Existing(s.job(b.uid).await.unwrap().unwrap())
    );
    assert_eq!(
        s.accept(&old, now).await.unwrap(),
        Accept::Expired,
        "a purged origin is never re-accepted"
    );
    // R93: the purge floor tells "cursor expired" from "nothing new"
    assert_eq!(
        s.purge_floor("job_event").await.unwrap(),
        head,
        "every event up to the head was purged"
    );
    assert_eq!(s.purge_floor("feed_item").await.unwrap(), 0);
    assert!(matches!(
        s.accept(&new_job("later", 4), now).await.unwrap(),
        Accept::Created(_)
    ));
    s.purge(now, 30 * 86_400, 7 * 86_400).await.unwrap();
    assert_eq!(
        s.purge_floor("job_event").await.unwrap(),
        head,
        "a newer row is not purged; the floor never falls"
    );
}

// ------------------------------------------------------------------ audit chain (R110)

fn audit(target: &str) -> AuditEntry {
    AuditEntry {
        actor_kind: "user".into(),
        sub: Some("alice".into()),
        roles: "admin".into(),
        method: "PATCH".into(),
        route: "/v1/admin/chains/{key}".into(),
        target: Some(target.into()),
        before: Some(r#"{"state":"active"}"#.into()),
        after: Some(r#"{"state":"paused"}"#.into()),
        result: 200,
        request_id: "r1".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn audit_rows_form_a_hash_chain() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "t").await.unwrap();
    let r1 = s.append_audit(&audit("evm:1"), 1).await.unwrap();
    let r2 = s.append_audit(&audit("evm:2"), 2).await.unwrap();
    assert_eq!(r1.prev_hash, vec![0; 32]);
    assert_eq!(r2.prev_hash, r1.row_hash);
    let rows = s.audit_log().await.unwrap();
    assert_eq!(
        verify_audit(&rows),
        Ok(r2.row_hash.clone().try_into().unwrap())
    );
    sqlx::query("UPDATE audit_log SET after = '{\"state\":\"active\"}' WHERE seq = ?")
        .bind(r1.seq)
        .execute(&s.pool)
        .await
        .unwrap();
    assert_eq!(
        verify_audit(&s.audit_log().await.unwrap()),
        Err(r1.seq),
        "a rewrite breaks the chain"
    );
}

#[tokio::test]
async fn a_deleted_middle_audit_row_breaks_the_chain() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "t").await.unwrap();
    let _r1 = s.append_audit(&audit("evm:1"), 1).await.unwrap();
    let r2 = s.append_audit(&audit("evm:2"), 2).await.unwrap();
    let r3 = s.append_audit(&audit("evm:3"), 3).await.unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq = ?")
        .bind(r2.seq)
        .execute(&s.pool)
        .await
        .unwrap();
    assert_eq!(verify_audit(&s.audit_log().await.unwrap()), Err(r3.seq));
}

#[tokio::test]
async fn store_restored_bumps_restore_epoch_and_is_audited() {
    let t = tmp();
    let url = t.url.clone();
    let s = SqliteStore::create(&url, "cli:1000").await.unwrap();
    let e = AuditEntry {
        actor_kind: "cli".into(),
        sub: Some("1000".into()),
        method: "CLI".into(),
        route: "store restored".into(),
        result: 0,
        request_id: "cli".into(),
        ..Default::default()
    };
    assert_eq!(s.mark_restored(&e, 5).await.unwrap(), 1);
    drop(s);
    let s = SqliteStore::open(&url, "node").await.unwrap();
    assert_eq!(s.identity().restore_epoch, 1);
    assert_eq!(
        s.identity().epoch,
        6,
        "the fencing epoch jumps to max(epoch + 1, now_ms = 5), then + 1 at open"
    );
    let log = s.audit_log().await.unwrap();
    assert_eq!(
        (log[0].actor_kind.as_str(), log[0].route.as_str()),
        ("cli", "store restored")
    );
}

// ------------------------------------------------------------------ configuration authority (R95)

#[tokio::test]
async fn bootstrap_imports_absent_entries_and_reports_drift() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "t").await.unwrap();
    let r = bootstrap(&s, &base_set(), 1).await.unwrap();
    assert_eq!(r.imported.len(), 6);
    assert!(r.drift.is_empty());
    let audits = s.audit_log().await.unwrap();
    assert_eq!(
        audits.len(),
        6,
        "one bootstrap audit row per imported entry"
    );
    assert!(audits.iter().all(|a| a.actor_kind == "bootstrap"));
    let loaded = s.load_config().await.unwrap();
    let mut want = base_set();
    want.namespaces.extend(
        ["~dex", "~gateway", "~mesh", "~node"].map(|n| NamespaceRow {
            name: n.into(),
            state: "active".into(),
            allow_call: false,
            max_live_jobs: 10_000,
            pool_work_per_minute: 6,
            chains: vec![],
        }),
    );
    want.namespaces.sort_by(|a, b| a.name.cmp(&b.name));
    want.chains.sort_by(|a, b| a.chain_key.cmp(&b.chain_key));
    assert_eq!(loaded, want, "load_config orders by key");

    // an admin change (state) is kept; a toml change is drift, not an overwrite
    sqlx::query("UPDATE chain SET state = 'paused' WHERE chain_key = ?")
        .bind(CHAIN)
        .execute(&s.pool)
        .await
        .unwrap();
    let mut toml = base_set();
    toml.tokens[0].decimals = 18;
    toml.chains[0].poll_ms = 500;
    toml.lanes[1].account_index = 7;
    let r = bootstrap(&s, &toml, 2).await.unwrap();
    assert!(r.imported.is_empty());
    assert_eq!(
        r.drift,
        [
            "chain:evm:22779",
            "token:evm:22779/0xAB",
            "lane:evm:22779/0xBB"
        ]
    );
    let loaded = s.load_config().await.unwrap();
    assert_eq!(
        loaded
            .chains
            .iter()
            .find(|c| c.chain_key == CHAIN)
            .unwrap()
            .state,
        "paused"
    );
    assert_eq!(loaded.tokens[0].decimals, 6);
    // the same toml again is neither drift nor import
    let r = bootstrap(&s, &base_set(), 3).await.unwrap();
    assert_eq!(r, BootReport::default());
}

#[tokio::test]
async fn bootstrap_imports_mesh_peers_and_policy() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "t").await.unwrap();
    let mut set = base_set();
    set.peers = vec![PeerRow {
        name: "partner-a".into(),
        url: "https://a.example.net:8550".into(),
        spki_sha256: "9f".repeat(32),
        class: "private".into(),
        chains: "evm:100".into(),
    }];
    set.policy = vec![PolicyRow {
        chain_key: "evm:100".into(),
        contract: "0xC0".into(),
        selector: "*".into(),
        support: "full".into(),
        submit: true,
        pool_visibility: "open".into(),
        min_fee: "0".into(),
        fee_recipient_allow: "any".into(),
        gossip: false,
    }];
    bootstrap(&s, &set, 1).await.unwrap();
    let loaded = s.load_config().await.unwrap();
    assert_eq!((loaded.peers, loaded.policy), (set.peers, set.policy));
    let mut bad = base_set();
    bad.chains = vec![];
    bad.tokens = vec![];
    bad.lanes = vec![];
    bad.namespaces = vec![];
    bad.policy = vec![PolicyRow {
        chain_key: "evm:1".into(),
        contract: "*".into(),
        selector: "*".into(),
        support: "full".into(),
        submit: true,
        pool_visibility: "open".into(),
        min_fee: "0".into(),
        fee_recipient_allow: "any".into(),
        gossip: false,
    }];
    assert!(
        bootstrap(&s, &bad, 2).await.is_err(),
        "contract '*' with submit is refused by the store (R86)"
    );
    // foreign keys (review F11)
    let orphan = |f: &dyn Fn(&mut ConfigSet)| {
        let mut x = ConfigSet::default();
        f(&mut x);
        x
    };
    let token = orphan(&|x| {
        x.tokens.push(TokenRow {
            chain_key: "evm:404".into(),
            address: "0x01".into(),
            decimals: 6,
            active: true,
        })
    });
    let lane = orphan(&|x| {
        x.lanes.push(LaneRow {
            chain_key: "evm:404".into(),
            label: "0x01".into(),
            account_index: 0,
            journal_max: None,
        })
    });
    for set in [token, lane] {
        assert!(
            bootstrap(&s, &set, 3).await.is_err(),
            "a row of an unknown chain: {set:?}"
        );
    }
    assert!(sqlx::query(
        "INSERT INTO api_key (key_id, namespace, scopes, state, created_by, created_at) \
                         VALUES ('k1', 'nobody', 'read', 'active', 't', 1)"
    )
    .execute(&s.pool)
    .await
    .is_err());
}

// ------------------------------------------------------------------ the auditor index (ABS-0012)

/// ABS-0012: the three questions, "the listed auditors", "members of a group", "entries of an auditor", over an add, a disable, an
/// enable again, a regrouping and a reorganisation (a range read again takes its blocks' rows back); each answer paged and
/// bounded, by chain, contract and nothing else; the line of blocks read, restarted by a gap; a store that lost its lock writes
/// nothing.
#[tokio::test]
async fn auditor_index_answers_after_changes_and_a_reorg() {
    use AuditorChange::*;
    let (_t, s) = scratch().await;
    let (c, other) = (vec![0x70; 20], vec![0x71; 20]);
    let [a, b, x, y] = [[0xa1; 32], [0xb2; 32], [0x11; 32], [0x12; 32]];
    let entry = |auditor: [u8; 32], block: i64, log_index: i64| AuditorEntry {
        auditor: auditor.into(),
        block,
        log_index,
        entry_ref: vec![(block * 10 + log_index) as u8; 32],
        shared: false,
        auditor_check: 1,
        epoch: 0,
        recorded: true,
    };
    let put = |from: i64, to: i64, changes: Vec<(i64, i64, AuditorChange)>, entries| {
        let rows = vec![(c.clone(), AuditorRows { changes, entries })];
        let s = &s;
        async move { s.index_auditors(CHAIN, from, to, &rows).await.unwrap() }
    };
    let listed = |after: Vec<u8>, limit: i64| {
        let (s, c) = (&s, c.clone());
        async move {
            s.auditor_subjects(CHAIN, &c, None, &after, limit)
                .await
                .unwrap()
        }
    };
    let group = |g: u32| {
        let (s, c) = (&s, c.clone());
        async move {
            let r = s
                .auditor_subjects(CHAIN, &c, Some(g), &[], 9)
                .await
                .unwrap();
            r.into_iter().map(|x| x.0).collect::<Vec<_>>()
        }
    };
    let entries = |of: [u8; 32], after: (i64, i64), limit: i64| {
        let (s, c) = (&s, c.clone());
        async move {
            let r = s
                .auditor_entries(CHAIN, &c, &of, after, limit)
                .await
                .unwrap();
            r.iter().map(|e| (e.block, e.log_index)).collect::<Vec<_>>()
        }
    };
    assert_eq!(s.auditor_line(CHAIN, &c).await.unwrap(), None);
    // the add: two auditors, two UAs in group 7, entries of both auditors
    put(
        10,
        19,
        vec![
            (11, 0, Listed(b, Some(50))),
            (11, 1, Listed(a, Some(40))),
            (12, 0, UaGroup(x, 7)),
            (12, 1, UaGroup(y, 7)),
            (12, 2, GroupAuditor(7, a)),
            (12, 3, UaAuditor(x, b)),
        ],
        vec![
            entry(a, 13, 0),
            entry(a, 13, 2),
            entry(b, 13, 1),
            entry(a, 14, 0),
        ],
    )
    .await;
    assert_eq!(
        listed(vec![], 9).await,
        [(a.to_vec(), 40), (b.to_vec(), 50)]
    );
    assert_eq!(listed(vec![], 1).await, [(a.to_vec(), 40)], "a page");
    assert_eq!(listed(vec![], 0).await.len(), 1, "the limit is clamped");
    assert_eq!(
        listed(a.to_vec(), 9).await,
        [(b.to_vec(), 50)],
        "the next page"
    );
    assert_eq!(group(7).await, [x, y]);
    assert_eq!(entries(a, (-1, -1), 2).await, [(13, 0), (13, 2)]);
    assert_eq!(entries(a, (13, 2), 2).await, [(14, 0)], "the next page");
    assert_eq!(entries(b, (-1, -1), 9).await, [(13, 1)]);
    // the disable and the regrouping
    put(
        20,
        29,
        vec![
            (21, 0, Listed(a, None)),
            (22, 0, UaGroup(x, 8)),
            (23, 0, UaGroup(y, 0)),
        ],
        vec![entry(b, 25, 0)],
    )
    .await;
    assert_eq!(listed(vec![], 9).await, [(b.to_vec(), 50)]);
    assert_eq!(
        (group(7).await.len(), group(8).await),
        (0, vec![x.to_vec()])
    );
    assert_eq!(
        entries(a, (-1, -1), 9).await.len(),
        3,
        "an entry keeps its auditor"
    );
    // enabled again
    put(30, 39, vec![(31, 0, Listed(a, Some(60)))], vec![]).await;
    assert_eq!(
        listed(vec![], 9).await,
        [(a.to_vec(), 60), (b.to_vec(), 50)]
    );
    assert_eq!(s.auditor_line(CHAIN, &c).await.unwrap(), Some((10, 39)));
    // blocks 22 and above reorganised: `x` stays in group 7, `y` too, `a` is disabled at 21, the entry at 25 is gone
    put(22, 29, vec![], vec![]).await;
    assert_eq!(listed(vec![], 9).await, [(b.to_vec(), 50)]);
    assert_eq!(
        (group(7).await, group(8).await.len()),
        (vec![x.to_vec(), y.to_vec()], 0)
    );
    assert_eq!(entries(b, (-1, -1), 9).await, [(13, 1)]);
    assert_eq!(s.auditor_line(CHAIN, &c).await.unwrap(), Some((10, 29)));
    // another contract, another chain, group 0
    assert!(s
        .auditor_subjects(CHAIN, &other, None, &[], 9)
        .await
        .unwrap()
        .is_empty());
    assert!(s
        .auditor_subjects("evm:7", &c, None, &[], 9)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        s.auditor_subjects(CHAIN, &c, Some(0), &[], 9).await,
        Err(StoreError::Invalid(_))
    ));
    // a gap starts the line again, and nothing read before it is answered: a disable, a regrouping or a reorganisation inside it
    // was not seen; the control is the read before it
    assert_eq!(
        (listed(vec![], 9).await.len(), group(7).await.len()),
        (1, 2)
    );
    put(40, 49, vec![], vec![entry(a, 41, 0)]).await;
    assert_eq!(s.auditor_line(CHAIN, &c).await.unwrap(), Some((40, 49)));
    assert!(listed(vec![], 9).await.is_empty());
    assert!(group(7).await.is_empty());
    assert_eq!(entries(a, (-1, -1), 9).await, [(41, 0)]);
    assert!(entries(b, (-1, -1), 9).await.is_empty());
    // the next range goes on from there
    put(50, 59, vec![(50, 0, Listed(b, Some(70)))], vec![]).await;
    assert_eq!(s.auditor_line(CHAIN, &c).await.unwrap(), Some((40, 59)));
    assert_eq!(entries(a, (-1, -1), 9).await, [(41, 0)]);
}

#[tokio::test]
async fn auditor_index_page_is_bounded_and_fenced() {
    let t = tmp();
    let s = SqliteStore::create(&t.url, "test").await.unwrap();
    let c = vec![0x70; 20];
    let many: Vec<(i64, i64, AuditorChange)> = (0..AUDITOR_PAGE + 1)
        .map(|i| {
            let mut a = [0u8; 32];
            a[24..].copy_from_slice(&i.to_be_bytes());
            (1, i, AuditorChange::Listed(a, Some(0)))
        })
        .collect();
    let rows = vec![(
        c.clone(),
        AuditorRows {
            changes: many,
            ..Default::default()
        },
    )];
    s.index_auditors(CHAIN, 1, 1, &rows).await.unwrap();
    let page = s
        .auditor_subjects(CHAIN, &c, None, &[], i64::MAX)
        .await
        .unwrap();
    assert_eq!(page.len() as i64, AUDITOR_PAGE);
    s.drop_lock_for_test();
    let _b = SqliteStore::open(&t.url, "b").await.unwrap();
    assert!(matches!(
        s.index_auditors(CHAIN, 2, 2, &rows).await,
        Err(StoreError::NotOwner)
    ));
}
