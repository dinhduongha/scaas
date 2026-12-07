### CTR-DEX-0031 — A received position is bound by a signed, listed reader
- old: — · status: current · owner: yes · date: 2026-11-10 · normative: contracts/dex.md#CTR-DEX-0031 · superseded-by: —

**Why.** Ownership of an ERC-721 position proves who holds it, not what it holds: a hostile submitter can mint the deposit
into its own position and hand over dust. Owner 2026-11-10, Q1 = A (R8): a signed and listed read-only reader per
position-manager family binds the signed pool, range and minimum liquidity; `exchangeTarget` carries the reader role beside
the target and executor roles (Fable P3: safe, no separate map now).
**Cost if wrong.** A reader per family (≈ 40 lines of views); a wrong reader fails closed (`PositionMismatch`).
**Source.** `docs/superpowers/specs/2026-11-10-dex-liquidity.md` §7.
