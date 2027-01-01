-- Node store v6 (SAU-0072, NODE-IDX-0010): "entries of a second auditor", beside the auditor index and as it an aid: the token's own
-- list (secondAuditorEntryAt) is the authority, and a second auditor needs no index to find its entries.
-- entry_ref: the payment's reference; pool 1, a pool payout's: on Zether its nullifier, on PQZ the payout's entry reference, a hash
--   over the nullifier; idx: its place in the token's list of that second auditor; state_copy 1: the entry carries the copy of the
--   token's auditor too; form, legs: the layout words of the record.
-- It is written with the auditor index, over the blocks of auditor_line: what a node of an older version read has no row here.
CREATE TABLE second_auditor_entry (chain_key TEXT NOT NULL, contract BLOB NOT NULL, second_auditor BLOB NOT NULL,
  block INTEGER NOT NULL, log_index INTEGER NOT NULL, entry_ref BLOB NOT NULL, idx INTEGER NOT NULL,
  state_copy INTEGER NOT NULL, pool INTEGER NOT NULL, legs INTEGER NOT NULL, form INTEGER NOT NULL,
  PRIMARY KEY (chain_key, contract, second_auditor, block, log_index)) STRICT, WITHOUT ROWID;
CREATE INDEX second_auditor_entry_block ON second_auditor_entry (chain_key, contract, block);
UPDATE meta SET value = '6' WHERE name = 'schema_version';
