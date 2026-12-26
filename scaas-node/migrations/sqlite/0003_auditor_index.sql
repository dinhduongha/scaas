-- Node store v4 (ABS-0012): an index of the auditors of a confidential token. The token's state is the authority; a row is an aid.
-- auditor_line: the blocks this store has read of a contract without a gap (an answer covers these alone).
-- auditor_event: every change, by the log's position; the current value of a (kind, subject) is its latest row, so taking back
--   the rows of a reorganised block gives the state before it. kind 0 the list (subject an auditor, value 1 enabled / 0
--   disabled, eta), 1 a UA's group (value u32 big-endian), 2 a UA's own auditor, 3 a group's auditor (value 32 bytes, 0 none).
-- auditor_entry: an entry's auditor and flag as the token recorded them. recorded 0: both record words are 0 on a token without
--   the list; the entry may carry no auditor copy.
CREATE TABLE auditor_line (chain_key TEXT NOT NULL, contract BLOB NOT NULL, from_block INTEGER NOT NULL,
  to_block INTEGER NOT NULL, PRIMARY KEY (chain_key, contract)) STRICT;
CREATE TABLE auditor_event (chain_key TEXT NOT NULL, contract BLOB NOT NULL, kind INTEGER NOT NULL, subject BLOB NOT NULL,
  block INTEGER NOT NULL, log_index INTEGER NOT NULL, value BLOB NOT NULL, eta INTEGER NOT NULL,
  PRIMARY KEY (chain_key, contract, kind, subject, block, log_index)) STRICT, WITHOUT ROWID;
CREATE INDEX auditor_event_value ON auditor_event (chain_key, contract, kind, value, subject);
CREATE INDEX auditor_event_block ON auditor_event (chain_key, contract, block);
CREATE TABLE auditor_entry (chain_key TEXT NOT NULL, contract BLOB NOT NULL, auditor BLOB NOT NULL, block INTEGER NOT NULL,
  log_index INTEGER NOT NULL, entry_ref BLOB NOT NULL, shared INTEGER NOT NULL, auditor_check INTEGER NOT NULL,
  epoch INTEGER NOT NULL, recorded INTEGER NOT NULL,
  PRIMARY KEY (chain_key, contract, auditor, block, log_index)) STRICT, WITHOUT ROWID;
CREATE INDEX auditor_entry_block ON auditor_entry (chain_key, contract, block);
UPDATE meta SET value = '4' WHERE name = 'schema_version';
