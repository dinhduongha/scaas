### NET-SUI-0002 — Sui keys per subject in Keys object
- old: CR-R3-5 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0002 · superseded-by: —

**Why.** As built keys live in each `Account<T>` (`meta.move:93-105`), so rotating a key on one coin type leaves the old key alive on another, and `dex::cancel`/`invalidate_nonces` accept any `Account<X>` of the maker (`dex.move:275-294`). A struct-layout change is a fresh package publish, and every publish is fresh and immutable anyway (NET-SUI-0015). SPECIFIED. Tests: rotate a key on `Keys` ⇒ the old key fails on `Account<USDC>` and `Account<SUI>` and cannot cancel orders on any market. The `Keys.policy` bit `POLICY_PASSKEY_FOR_VALUE` is defined in NET-ALL-0023.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 672.
