### CTR-TOK-0016 — getWrapper keyed by creator and underlying
- old: UD:§20.3 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/token-wrappers.md#CTR-TOK-0016 · superseded-by: —

**Why.** Wrappers are looked up by `(creator, underlying)`, so two creators never collide and no global "official" wrapper exists. Three lookups answer three questions: getWrapper(creator, underlying) is A's xDAI wrapper; getWrapperCount / getWrapperAt list all of A's xDAI wrappers (one per curve or fee schedule); deployCountFor / deployedFor list every zDAI wrapper of every creator so the market can compare A with B. There is no uniqueness on `underlying` alone and no name or symbol review: `zDAI-A` and `zDAI-B` coexist normally.
**Cost if wrong.** A global wrapper slot invites squatting.
**Source.** `research/_USER-DECISIONS.md:1210`
Change (owner 2026-12-02 and 2026-12-04, [CTR-TOK-0032](CTR-TOK-0032.md); status: SPECIFIED): one more lookup, `publicWraps(underlying)`, answers "the wraps the public creator made" for an underlying, six addresses in a fixed order. It is a fact of provenance like `getWrapper(creator, underlying)` with the creator fixed to the factory's public creator id; it is not an "official" wrapper, there is still no uniqueness on the underlying alone, and any creator's own wraps of the same underlying coexist with it.
