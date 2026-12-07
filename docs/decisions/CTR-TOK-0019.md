### CTR-TOK-0019 — Multi wrap checks only its own leg's reserve
- old: — · status: current · owner: yes · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0019 · superseded-by: —

**Why.** The reserve rule (CTR-TOK-0005) stays per leg: `wrap`/`addReserve` on leg A check only leg A's `balanceOf ≥ reserve`, and a shortfall on another leg is disclosed and alerted on instead of blocking intake. Rejected: checking every leg on a multi `wrap` and `addReserve` (at most 8 `balanceOf`, as `executeRate` already does) — it would amend CTR-TOK-0005.
**Cost if wrong.** After one leg loses backing, new deposits into a good leg mint at par into an under-backed pool and early exiters take the good assets those deposits brought; the mitigation is off-chain (per-leg backing alerts, issuer pausing intake by communication, wallets showing per-leg backing).
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:596` (owner decision 2026-10-06, implementation review L3); `history/specs/2026-10-06-token-wrappers-v2.md:925` (the open question it answers)
