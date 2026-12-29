### NODE-JOB-0021 — The node's queue claims by kind: a stopped kind never hides another
- old: — · status: current · owner: yes · date: 2026-11-02 · normative: node/job-api.md#NODE-JOB-0021 · superseded-by: —

**Rule.** The node's own queue claims by kind, so a stopped kind never hides another, and each namespace has a `call` quota.
**Why.** A stopped kind stays queued, and on an oldest-first read its backlog hides every other kind. The node is open and any consumer can run it, so the guarantee is the node's (owner correction 2026-11-02).
**Cost if wrong.** A free `call` backlog stops payments on a lane with budget left.
**Source.** owner correction 2026-11-02, ua8-soroban B9a review.
