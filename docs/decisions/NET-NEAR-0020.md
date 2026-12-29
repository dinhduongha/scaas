### NET-NEAR-0020 — NEAR: resumable keyless deploy, foreign accounts not adopted
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0020 · superseded-by: —

**Rule.** `deploy.sh near <rpc>` (Python, stdlib + `cryptography`): sub-accounts of the funder, temporary keys in a
git-ignored 0600 resume file (fsynced with its directory) before use, idempotent steps, keys deleted and the gate last,
`deployments/<genesis>.json` after the gate (ruling I3, controller 2026-10-29); a resume file holding accounts outside
the plan is refused and kept; an existing token is adopted only when `ft_metadata` and the new `admin()` view match; a
deployments directory in the checkout that git does not ignore is refused (rulings N1–N3). An existing account with
the same wasm under the same funder and symbols is still taken as part of the deployment (only metadata and admin are
compared). Status: BUILT (`43782d33`, `8c58cf8a`, `870caf05`).
**Why.** A failed step used to leave accounts with a full-access key whose secret lived only in memory (about 7.6 NEAR
per token unrecoverable).
**Cost if wrong.** A refused adoption needs an operator decision; a fully foreign same-code deployment is still adopted
(TODO.md).
**Source.** near-algorand Task 19 report (fix 3 I3, fix 4 N1–N3), review.
