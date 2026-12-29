### CTR-UA-0049 — `bls12381-multi`: every member's PoP over distinct per-member messages, checked on chain at registration
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0049 · superseded-by: —

**Status.** BUILT (as CTR-UA-0047). UNAUDITED; the batched form is an **external-audit item** (no published proof known; argued in
the algebraic group model and the random-oracle model under spec §4's two conditions).
**Why.** All n members at registration make every subset's aggregate key safe (Q12); n + 1 pairings once instead of a check per
verify; the textbook per-member PoP was weighed and not taken (spec §4).
**Cost if wrong.** A rogue-key forgery against every subset of the group; one withholding member blocks registration (liveness).
**Source.** Owner 2026-11-19, the remaining questions as proposed (review F3, Q12); N5 (member signers derive `popMsg`), revision 4.
