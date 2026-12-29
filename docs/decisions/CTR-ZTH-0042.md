### CTR-ZTH-0042 — The sender may leave the auditor out of one transfer
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0042 · superseded-by: —

Change (2026-10-11): owner — only under `auditorMode = OPTIONAL` (CTR-ZTH-0049); NONE forces every `C_aud = O`, FULL every `C_aud ≠ O`. Built (P3): open on every token with an auditor key. Source add: owner, 2026-10-11.

**Why.** On a token whose auditor is on, the sender may set every `C_aud_j = O` and the statement `Y_a = O`; a mix reverts. The owner accepted that the auditor then reads nothing for that transfer and that the opt-out is publicly visible.
**Cost if wrong.** Without it the auditor-on token forces every transfer into the auditor's view; with a mix allowed a proof could verify under either choice.
**Source.** `history/specs/2026-10-08-zether-multi-recipient-design.md` §2 (Z12), §5.
