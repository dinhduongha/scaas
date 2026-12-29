### CTR-TOK-0016 — getWrapper keyed by creator and underlying
- old: UD:§20.3 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/token-wrappers.md#CTR-TOK-0016 · superseded-by: —

**Why.** Wrappers are looked up by `(creator, underlying)`, so two creators never collide and no global "official" wrapper exists. Three lookups answer three questions: getWrapper(creator, underlying) is A's xDAI wrapper; getWrapperCount / getWrapperAt list all of A's xDAI wrappers (one per curve or fee schedule); deployCountFor / deployedFor list every zDAI wrapper of every creator so the market can compare A with B. There is no uniqueness on `underlying` alone and no name or symbol review: `zDAI-A` and `zDAI-B` coexist normally.
**Cost if wrong.** A global wrapper slot invites squatting.
**Source.** `research/_USER-DECISIONS.md:1210`
