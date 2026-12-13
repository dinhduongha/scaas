### NODE-JOB-0004 — Idempotency key and payload hash
- old: R91 · status: current · owner: yes · date: 2026-10-06 · normative: node/job-api.md#NODE-JOB-0004 · superseded-by: —

**Why.** Retries never duplicate; JCS makes the hash independent of key order and whitespace.
**Cost if wrong.** A changed payload under one key flags attention instead of a duplicate.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 113.
