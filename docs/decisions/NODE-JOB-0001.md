### NODE-JOB-0001 — Call jobs limited to selector/target table
- old: CR-PD-1(c) · status: current · owner: yes · date: 2026-10-08 · normative: node/job-api.md#NODE-JOB-0001 · superseded-by: —

Change: a token's own signed entry points travel only as `metatx` jobs. Source add: §3 MG-3, MG-6, §7 NODE-JOB-0001/0019.
Change (2026-11-09, owner Q1 B, group 3i): a `service` row comes from operator config checked against the contract's `servicePullEntries()` both directions ([NODE-JOB-0025](../node/job-api.md#NODE-JOB-0025)), not from a node release. Status: BUILT (T79 `711f4f35`).
