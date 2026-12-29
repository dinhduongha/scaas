### CTR-TOK-0018 — Factory is the critical immutable artifact
- old: UD:§20.6 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/token-wrappers.md#CTR-TOK-0018 · superseded-by: —

**Why.** The factory is the most critical immutable artifact: every clone inherits its code choices.
**Cost if wrong.** A factory bug is inherited by every token created through it until a new factory ships.
**Source.** `research/_USER-DECISIONS.md:1288`

Change (2026-10-20): owner 2026-10-20 (plan 5g-Z2) — the chain and verifier checks leave the factory for the
implementations' `initialize`: a Zether token reverts `VerifierUnsupportedOnThisChain` when the release's transfer
verifier's `isSupportedOnThisChain()` is false or unanswered (`ZetherLib.init`, was the factory's `_checkZether`), and
outside a dev chain (`ZetherSafety`); a PQZ token runs `PqzSafety` (was also `_checkPqz`). The factory keeps one generic
gate, `setKindEnabled(kind, on)` (registrar; it replaces `setZetherEnabled` / `setPqzEnabled`); **controller proposal,
owner may override:** the plain kinds start enabled, the confidential kinds disabled, and `setKindEnabled` itself runs
no chain check (the token's `initialize` does). Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).
