### CTR-ZTH-0005 — Inner fee to beneficiary pending; outer fee public
- old: RS2-4, UD:§10:fee-layers · status: current · owner: yes · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0005 · superseded-by: —

**Why.** Two fee layers: an inner confidential fee to a beneficiary's pending balance and an outer public fee for the relayer. A holder whose money is all confidential has no public token to pay an outer fee; the inner fee (`C_fee`, debited from the encrypted balance) is the only way such an account can pay a relayer. Fee first, amount second: the proof shows `fee >= 0`, `v >= 0`, `b - fee >= 0` and `(b - fee) - v >= 0` together.
**Cost if wrong.** One fee layer would either leak the amount or leave relayers unpaid.
**Source.** `history/specs/2026-10-03-zether-design.md:590`, `research/_USER-DECISIONS.md:351`

Change (2026-10-20, owner ruling D19, built in plan 5h Task 3z `7733910e`): the inner fee is no longer `pend_ben += [fee]G`: `ZetherLib` debits `totalShielded -= fee` and returns it, and the token pays `fee · shieldScale` from `SHIELD_POOL` to the beneficiary's **public** UA-ledger balance (needs a registered, UA-ledger-enabled beneficiary; visible on `UATransfer`). The relation is unchanged (`fee` was public in the statement). This is the `txFee` of CTR-PQZ-0006. Status: decided; built.
