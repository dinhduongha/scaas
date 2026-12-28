### CTR-AS-0005 — Freeze semantics and bounded freeze duration
- old: R204 · status: current · owner: no · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0005 · superseded-by: —

**Why.** Freezes have defined semantics and a bounded duration, so a freeze is not a silent confiscation.
**Cost if wrong.** Unbounded freezes are de facto seizures.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:102`

Change (owner 2026-12-27; owner: yes; status: BUILT, UNAUDITED, tests `smartcontracts/evm/test/as/AdminRefs.t.sol`): the latest reference of a freeze and of an
unfreeze is kept in state, one word a subject, beside the record it belongs to; no history
([PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023), [ARCH-POS-0049](ARCH-POS-0049.md)). The
reference stays required. The same ruling keeps an operator transfer's latest reference. Its layout is a controller
call (2026-12-27; owner: no, the owner may override): the word is appended to the account's freeze record, with a byte
in that record's free bits that names the act; the revocation that ends a record-backed freeze writes its `reasonRef`
there as a third act; an operator transfer's word is keyed by the account debited.
