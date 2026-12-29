### CTR-ZTH-0030 — Derive s from seed via PRF
- old: UD:§13.2 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/zether.md#CTR-ZTH-0030 · superseded-by: —

Change (2026-10-27): owner ruling 2026-10-27, C0-1 (ii) — **every auditor copy of an audited multi-recipient leg has its own randomness `t_j`**, derived like `s`: `t_j = HKDF-SHA256(seed_zether, "SCAAS-ZETHER-AUD-T-V1" ‖ chainUid ‖ token ‖ fromUA ‖ be32(sendCounter) ‖ salt ‖ be32(j), L = 64) mod r` (`j` 0-based; prover `derive_t`; the salt is re-drawn if `s` or any `t_j` is 0), so it is independent of `s` and of the other legs and the sender re-derives it for recovery (CTR-ZTH-0050). The single format keeps its one copy under `s`. Status: **done** (review2 T3, branch `review2-fix`; `proofSystemId` / `proofSystemIdMulti` = `keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3"[ ‖ "/multi"])`, `…/v2` refused).

Change (2026-10-11): owner — `s = HKDF-SHA256(seed_zether, "ZTX/s/v2" ‖ chainUid ‖ token ‖ fromUA ‖ sendCounter ‖ salt)` with 16 fresh random bytes per build, published with the transfer and not checked by the contract (built in P3b). The counter-only form reused `s` on a retry (`C_aud₁ − C_aud₂ = [v₁ − v₂]G`, failed-transaction calldata is public); the built amount-mixing form made the sender remember amounts. Source add: owner, 2026-10-11.

**Why.** The sender randomness `s` is derived from the seed by a PRF, so nothing per transfer needs storing. The research sketch was s = HKDF-SHA256(seed_zether, info = "ZTX/s/v1" ‖ chainId ‖ tokenAddress ‖ fromUA ‖ sendCounter) with the `sendCounter` read from the chain, so a wallet restored from its seed alone can still prove every past transfer.
**Cost if wrong.** Stored randomness is one more secret to lose or leak.
**Source.** `research/_USER-DECISIONS.md:727`
