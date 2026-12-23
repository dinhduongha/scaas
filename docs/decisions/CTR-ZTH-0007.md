### CTR-ZTH-0007 — Outer FIXED fee uncapped; PERCENT forbidden
- old: RS2-6, UD:§3, UD:§3.2, UD:§3.4 · status: current · owner: yes · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0007 · superseded-by: —

**Why.** Confidential ops take only an absolute FIXED outer fee; PERCENT would reveal the amount through the fee.
**Cost if wrong.** A percentage fee on a hidden amount is an amount oracle.
**Source.** `history/specs/2026-10-03-zether-design.md:594`, `research/_USER-DECISIONS.md:102`, `research/_USER-DECISIONS.md:124`, `research/_USER-DECISIONS.md:164`

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **a hidden relayer-fee leg with a public floor is not a
percentage fee on a hidden amount.** `PERCENT` stays refused on every confidential operation, and the inner fee stays
one public constant per token. A taxed confidential payment may carry the relayer's fee as a hidden leg `F` whose
floor is public: a fixed floor `F_min` (fee mode (c)) or a percentage floor `p_min` on the net (fee mode (d)); the fee
itself is never public and is no public function of the amount. The public learns only that a fee leg exists and its
floor; in mode (d) the relayer, once it reads `F`, knows `minAmt ≤ N < 10^6·(F + 1)/p_min` (accepted). Why: the leak
this entry closes is a public fee computed from a hidden amount; a proven hidden leg has none. Rule:
[CTR-ZTH-0054](CTR-ZTH-0054.md), [CTR-GOV-0035](CTR-GOV-0035.md); spec
[ZTX-0001](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0001).
