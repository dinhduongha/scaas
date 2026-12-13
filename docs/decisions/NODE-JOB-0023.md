### NODE-JOB-0023 — A PQZ job names the key version it debits; stale, reused, unknown, pending and rotated versions are refused by name
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: node/job-api.md#NODE-JOB-0023 · superseded-by: —

**Rule.** `keyVersion` is a named field (a `uint64` decimal string) of every PQZ debit, rollover and prepare; the registry rows take the version (`setPqzKey(ua, version, …)`, `storePqzPop(ua, version, pqzPop)`); the rollover is one row per kind (`UARollOver` on Zether, `UAPqzRollOver` on PQZ). Refusals: `PQZ_KEY_STALE`, `PQZ_KEY_REUSED` (`dead`), `PQZ_KEY_VERSION_UNKNOWN` (queued), `PQZ_KEY_ROTATION_PENDING` at intake (`dead`, nothing simulated), `PQZ_KEY_ROTATED` (queued, never `dead`) only after a `UAPqzKeyCurrent` of a party in the last 10,000 blocks, with the simulation error. Indexer rows `UAPqzKeyAdded` (feed `pqz_pending`), `UAPqzPopStored`, `UAPqzKeyCurrent` (feed `pqz_current`), and `Credited` / `Debited` / `PqzRolledOver` with `key_version`. Keepers run per `(ua, version)`. **UNAUDITED.**

**Status.** BUILT (T55, `scaas-node/src/{abi,guard,submit,typed,indexer}.rs`, `tests/e2e.rs`); the keeper per `(ua, version)` SPECIFIED (the node has no keeper yet).

**Why.** Owner rulings O1–O7 and R1–R6 of 2026-11-06 make PQZ state per `(ua, version)` (CTR-UA-0042, CTR-PQZ-0031); a job that does not name the version it debits cannot be checked before simulation, and a rotation must never leave a job silently `dead` while it may still land.

**Cost if wrong.** A debit on a stale or pending version reverts after the lane paid for it, or a rotating UA's in-flight credits are reported dead and lost to the sender's view.

**Source.** Owner 2026-11-06 (O1–O7, R1–R6); spec `superpowers/specs/2026-11-06-pqz-key-versions.md` §7, §12; plan `superpowers/plans/2026-11-04-ua-mtx-merge.md` T55.
