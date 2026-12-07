### NODE-LANE-0022 — Node simulates unwrap jobs, never batches them
- old: R148(node) · status: current · owner: yes · date: 2026-10-08 · normative: node/submit-lanes.md#NODE-LANE-0022 · superseded-by: —

Change: a gasless unwrap is `mtxExecute` with the token's allowlisted `unwrap` calldata (`to = value = 0`); the pseudo-op and `mtxUnwrap*` are transitional. Source add: §3 MG-2, MG-3, §7 CTR-MTX-0012.
