### NODE-JOB-0028 — PQZ jobs on an opening token: named opening fields, the holder-signed rollover, refusals by name
- old: — · status: current · owner: yes · date: 2026-11-13 · normative: node/job-api.md#NODE-JOB-0028 · superseded-by: —

**Rule.** (Summary; normative [job-api.md](../node/job-api.md#NODE-JOB-0028).) Op 1 carries `uFrom`, `openingTo` / `openingAuditor` `{mlkemCt, x25519Eph, sealedSeed}` (field names as the contract's structs); `mtxRollOverSigned` with a bounded `skip` and the holder's `@ua` signature on both relay paths; scoped key rows; the key class read from `pqzVerifyConfig()`; refusals `ROLLOVER_SIGNED_ONLY`, `AUDITOR_KEY_MISSING`, `TX_EXCEEDS_CHAIN_LIMIT`, zero sends.
**Status.** SPECIFIED. UNAUDITED.
**Why.** The node is open: what a token refuses it refuses first by name, and it never sends what cannot land.
**Cost if wrong.** A keeper rollover or an unfit op would be sent and fail on chain, or a job would go `dead` silently on the old shape.
**Source.** Owner rulings of 2026-11-13 (on CTR-PQZ-0037's Source line); spec `superpowers/specs/2026-11-13-pqz-three-keys.md` §13, §14 item 22.
