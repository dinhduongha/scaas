-- Node store v5 (NODE-STO-0011 and store.md "The durable doors' rows"): what the durable EVM door and both pools share.
-- SQLite cannot alter a CHECK: `job` is built again, every row copied, its indexes created again. No table references `job`.
-- New: kind `ua_metatx` (with its digest) and `pqz_call` (without one); valid_until_block, the job's block bound, 32 bytes
-- big-endian (a uint256: compared bytewise it is a number), NULL without one; index job_queue, the door's queue order
-- (updated_at of a queued `~gateway` row is its last entry into `queued`).
CREATE TABLE job_v5 (
  uid             INTEGER PRIMARY KEY,
  namespace       TEXT NOT NULL REFERENCES namespace (name),
  origin_scope    TEXT NOT NULL, origin_producer TEXT NOT NULL, origin_key TEXT NOT NULL,
  generation      INTEGER NOT NULL DEFAULT 0,
  client_ref      TEXT,
  chain_key       TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('metatx', 'ua_metatx', 'call', 'pqz_call', 'signed_op', 'tombstone')),
  digest          BLOB CHECK (digest IS NULL OR length(digest) = 32)
                  CHECK ((digest IS NULL) = (kind IN ('call', 'pqz_call', 'tombstone'))),
  payload         BLOB CHECK ((payload IS NULL) = (kind = 'tombstone')),
  payload_hash    BLOB CHECK (payload_hash IS NULL OR length(payload_hash) = 32)
                  CHECK ((payload_hash IS NULL) = (kind = 'tombstone')),
  valid_until     INTEGER NOT NULL,
  valid_until_block BLOB CHECK (valid_until_block IS NULL OR length(valid_until_block) = 32),
  lane_hint       TEXT,
  bus_scope       TEXT NOT NULL DEFAULT 'restricted' CHECK (bus_scope IN ('restricted', 'open', 'public')),
  private_window_secs INTEGER NOT NULL DEFAULT 120,
  published_at    INTEGER,
  hold            INTEGER NOT NULL DEFAULT 0,
  state           TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'signed', 'broadcast', 'mined',
                                                 'reverted', 'dead', 'consumed', 'cancelled')),
  lane_label      TEXT, outer_nonce INTEGER, tx_hash TEXT, claim_block INTEGER,
  attempt_count   INTEGER NOT NULL DEFAULT 0, last_error TEXT, last_seq INTEGER,
  created_at      INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CONSTRAINT job_origin UNIQUE (namespace, origin_scope, origin_producer, origin_key, generation)) STRICT;
INSERT INTO job_v5 (uid, namespace, origin_scope, origin_producer, origin_key, generation, client_ref, chain_key, kind, digest,
    payload, payload_hash, valid_until, lane_hint, bus_scope, private_window_secs, published_at, hold, state, lane_label,
    outer_nonce, tx_hash, claim_block, attempt_count, last_error, last_seq, created_at, updated_at)
  SELECT uid, namespace, origin_scope, origin_producer, origin_key, generation, client_ref, chain_key, kind, digest,
    payload, payload_hash, valid_until, lane_hint, bus_scope, private_window_secs, published_at, hold, state, lane_label,
    outer_nonce, tx_hash, claim_block, attempt_count, last_error, last_seq, created_at, updated_at FROM job;
DROP TABLE job;
ALTER TABLE job_v5 RENAME TO job;
CREATE INDEX job_sched   ON job (chain_key, state, uid);
CREATE INDEX job_journal ON job (chain_key, lane_label, outer_nonce);
CREATE UNIQUE INDEX job_live_digest ON job (chain_key, digest)
  WHERE digest IS NOT NULL AND state IN ('queued', 'leased', 'signed', 'broadcast');
CREATE INDEX job_queue   ON job (chain_key, namespace, updated_at, uid) WHERE state = 'queued';

-- one live claim per pool operation (NODE-JOB-0030); claim_key: the nullifier, for step_2 the depositNo (32 bytes big-endian)
CREATE TABLE pool_spend_claim (chain_key TEXT NOT NULL, token TEXT NOT NULL,
  class TEXT NOT NULL CHECK (class IN ('first_spend', 'link', 'step_b', 'step_2')),
  claim_key BLOB NOT NULL, job_uid INTEGER NOT NULL,
  PRIMARY KEY (chain_key, token, class, claim_key)) STRICT;
-- every hash the outer nonce of a journaled pool job or EVM door row can settle by: the first, each replacement, each
-- gap-filler, written before that hash is sent; deleted at the nonce's settlement, never by feed retention
CREATE TABLE pool_nonce_tx (chain_key TEXT NOT NULL, lane_label TEXT NOT NULL, outer_nonce INTEGER NOT NULL,
  tx_hash TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('operation', 'gap_filler')), job_uid INTEGER NOT NULL,
  restore_epoch INTEGER NOT NULL,
  PRIMARY KEY (chain_key, lane_label, outer_nonce, tx_hash)) STRICT;

-- the pool settings both pools read (NODE-STO-0003)
ALTER TABLE chain ADD COLUMN pool_max_valid_for_secs INTEGER NOT NULL DEFAULT 2592000;
ALTER TABLE namespace ADD COLUMN pool_work_per_minute INTEGER NOT NULL DEFAULT 6;
UPDATE meta SET value = '5' WHERE name = 'schema_version';
