### CTR-GOV-0013 — MODERATE only on public balances
- old: governance:moderate-public · status: current · owner: yes · date: 2026-11-02 · normative: decisions/CTR-GOV-0013.md#CTR-GOV-0013 · superseded-by: —

**Rule.** `MODERATE` moves public balances only, on every kind; it never moves a shielded balance. [CTR-GOV-0008](CTR-GOV-0008.md) stands otherwise.
**Status.** Decided, not built: `MODERATE` has no body (CTR-GOV-0008); SPECIFIED. It binds the regulated confidential kinds (CTR-GOV-0017).
**Why.** A shielded balance cannot be moved without its owner's proof.
**Cost if wrong.** A regulator of a confidential kind has no moderator's reach over shielded value.
**Source.** Owner 2026-11-02.
Change (2026-11-10, ua-mtx-merge T19; status: BUILT for bit 22, UNAUDITED): `operatorTransfer` (bit 22, [CTR-GOV-0020](CTR-GOV-0020.md)) moves public balances only, on every regulated kind, the confidential ones included (T32 `e46cdb71`; `test/as/OperatorTransfer.t.sol`, `confidential/ZetherOperator.t.sol`, `PqzOperator.t.sol`); bit 21 has no body (CTR-GOV-0008's Change).
