### CTR-TOK-0010 — Only creation-time visible admin exceptions
- old: R142 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0010 · superseded-by: —

**Why.** Only publicly visible admin exceptions exist, so a holder can read every power over a token before acquiring it. Features stay creation-time ([CTR-TOK-0022](../contracts/token-wrappers.md#CTR-TOK-0022)); the earlier creation-time-only roles are superseded by roles the owner grants and revokes (owner ruling), all public on chain.
**Cost if wrong.** Hidden or later-added powers would make provenance meaningless.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:138`
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0008, -0012, -0013): no role moves balances except under `FORCE` or `MODERATE`, on public balances, chosen at creation (neither built); a hybrid's issuer mints unbacked units under `maxSupply`. Status: hybrid BUILT on branch `governance` (T9 `20620a1e`); `FORCE` and `MODERATE` SPECIFIED.
