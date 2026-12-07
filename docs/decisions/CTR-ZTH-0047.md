### CTR-ZTH-0047 — Regulated flags are refused on confidential kinds
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0047 · superseded-by: —

**Why.** Flags 5–8 (`FREEZE`, `FORCE`, `PAUSE`, `ALLOWLIST`, CTR-AS-0017) are refused on `NORMAL_ZETHER` / `WRAPPED_ZETHER`; valid flags are `PAYABLE`, `MINTABLE`/`BURNABLE` (`NORMAL_ZETHER`), `RATE_ADJUSTABLE`/`WRAP_DISABLEABLE` (`WRAPPED_ZETHER`). A confidential balance can be frozen but not seized on public chains.
**Cost if wrong.** Every control combination on a confidential kind would need its own audited implementation.
**Source.** `history/specs/2026-10-08-token-tree-design.md` T11, §6.3.
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0003, -0006, -0012, -0017, -0018): the refused flags are 5–9, with `DENYLIST`; the refusal is the built state, not a permanent rule, since the regulated confidential kinds (ids 10, 11) follow CTR-GOV-0017 (BUILT since, see CTR-GOV-0017; status corrected by the core L2 review, 2026-12-05; it said SPECIFIED); `RESCUABLE` and, on `WRAPPED_ZETHER`, the hybrid's `MINTABLE` are valid. The reserve invariants of CTR-ZTH-0022 and CTR-ZTH-0044 hold on a non-hybrid; a hybrid claims none. CTR-ZTH-0094's `AdminLib.init` is `GovernanceLib.init`. Status: BUILT on branch `governance` (T3 `7825361b`, T9 `20620a1e`, T10 `dc9bfde0`).
