### CTR-ZTH-0005 — Inner fee to beneficiary pending; outer fee public
- old: RS2-4, UD:§10:fee-layers · status: current · owner: yes · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0005 · superseded-by: —

**Why.** Two fee layers: an inner confidential fee to a beneficiary's pending balance and an outer public fee for the relayer. A holder whose money is all confidential has no public token to pay an outer fee; the inner fee (`C_fee`, debited from the encrypted balance) is the only way such an account can pay a relayer. Fee first, amount second: the proof shows `fee >= 0`, `v >= 0`, `b - fee >= 0` and `(b - fee) - v >= 0` together.
**Cost if wrong.** One fee layer would either leak the amount or leave relayers unpaid.
**Source.** `history/specs/2026-10-03-zether-design.md:590`, `research/_USER-DECISIONS.md:351`

Change (2026-10-20, owner ruling D19, built in plan 5h Task 3z `7733910e`): the inner fee is no longer `pend_ben += [fee]G`: `ZetherLib` debits `totalShielded -= fee` and returns it, and the token pays `fee · shieldScale` from `SHIELD_POOL` to the beneficiary's **public** UA-ledger balance (needs a registered, UA-ledger-enabled beneficiary; visible on `UATransfer`). The relation is unchanged (`fee` was public in the statement). This is the `txFee` of CTR-PQZ-0006. Status: decided; built.

Change (2026-12-08, owner): the beneficiary of the inner fee takes any UA, the native id of an address included. The fee is a payment from `SHIELD_POOL` to a public UA-ledger balance (the Change of 2026-10-20) and the public side may be any UA (CTR-ZTH-0051), so the check that the beneficiary is registered as `zether-bls12381` (`ZetherLib._innerFee`, `AccountNotRegistered`), which guarded the confidential credit of before plan 5h, leaves. Controller call 2026-12-08 (the owner may override): the beneficiary is under the existing recipient rule of an unshield (CTR-ZTH-0051), no new rule: zero pays no fee; a padded address that is neither pool, or a registered SIGNING derived UA (a registered Zether UA is one), is paid; `SHIELD_POOL`, `UA_POOL`, the token itself and a derived UA that is not a registered SIGNING UA are refused with the unshield's errors. Without it a fee to `SHIELD_POOL` would leave `balanceOf(SHIELD_POOL)` above `totalShielded · shieldScale`, and a fee to an unregistered derived id would be unspendable. The relation and the statement are unchanged. Status: decided; BUILT by the Zether pool L2 plan's Task 35 (`superpowers/plans/2026-12-05-zether-anonymity-l2.md`), `45ace4a1b`.

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **a taxed confidential payment may carry a hidden fee
leg beside the inner fee.** The inner fee is unchanged: `confidentialFee`, public in the statement, paid in public
units from `SHIELD_POOL` to the beneficiary UA; it is fee mode (b) of the taxed payment. Fee modes (c) and (d) add a
third confidential leg to a relayer that holds a Zether account, above the token's floors under bit 33
`RELAY_FEE_MIN`; that leg is a credit to `pending`, as a transfer leg is. Rule: [CTR-ZTH-0054](CTR-ZTH-0054.md);
spec [ZTX-0010](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0010).
