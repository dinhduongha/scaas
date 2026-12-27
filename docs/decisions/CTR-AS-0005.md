### CTR-AS-0005 — Freeze semantics and bounded freeze duration
- old: R204 · status: current · owner: no · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0005 · superseded-by: —

**Why.** Freezes have defined semantics and a bounded duration, so a freeze is not a silent confiscation.
**Cost if wrong.** Unbounded freezes are de facto seizures.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:102`

Change (owner 2026-12-27; owner: yes; status: SPECIFIED, nothing built): the latest reference of a freeze, of an
unfreeze or of the revocation that ended a record-backed freeze is kept in the account's freeze record, one word, with
a byte that names the act; no history ([PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023),
[ARCH-POS-0049](ARCH-POS-0049.md)). The reference stays required. The same rule keeps an operator transfer's latest
reference, by the account debited.
