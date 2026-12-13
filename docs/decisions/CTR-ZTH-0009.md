### CTR-ZTH-0009 — Auditor key immutable, set at initialize
- old: RS2-8 · status: current · owner: no · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0009 · superseded-by: —

**Why.** The auditor key is immutable and set at `initialize`; there is no setter.
**Cost if wrong.** A settable auditor key would let an admin start reading every future transfer.
**Source.** `history/specs/2026-10-03-zether-design.md:596`

Change (owner 2026-11-17, [CTR-GOV-0031](CTR-GOV-0031.md), [CTR-ZTH-0095](../contracts/zether.md#CTR-ZTH-0095); status: BUILT at `eb05597c8`: `smartcontracts/evm/src/zether/ZetherLib.sol`, `test/zether/ZetherAuditor.t.sol`, `test/as/confidential/AuditorKinds.t.sol`, UNAUDITED; status corrected by the core L2 review, 2026-12-05; it said SPECIFIED, nothing built): the key is immutable only on a token created without bit 32 `AUDITOR`; with it, any holder of the bit replaces the key, with the new auditor's proof of possession, after `max(noticePeriod(), grantDelay)` (at once when 0), every audited entry keeping the key of its epoch. The cost above is accepted for tokens that set the bit, bounded by the consent, the delay, the public proposal and the admin's revoke before the apply.
