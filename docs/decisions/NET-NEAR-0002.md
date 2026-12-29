### NET-NEAR-0002 — NEAR token: a new record's storage from the attached deposit in transfer_to_ua and mint
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0002 · superseded-by: —

**Rule.** `ft_transfer`, `ft_transfer_call`, `transfer_to_ua` and the admin `mint` take exactly 1 yoctoNEAR when the
receiver's record exists (a registered account, an existing UA record); when it does not, the attached deposit must
cover the new record (registration 125 B, UA record 89 B, × `env::storage_byte_cost()`), the record is created and
the excess is refunded to the predecessor in the same receipt; less panics. Spec §3.2's "1 yoctoNEAR" for
`transfer_to_ua` is thus refined by §2 row 15 (the caller pays every record it creates); `mint` follows the same rule.
Status: BUILT (near-algorand Task 4, commits `54b1cf6d` and `839142fc`). Controller call 2026-10-28,
owner may override.
**Why.** A new UA record or registration costs storage stake that someone must pay; users hold no NEAR (spec §0), so
the caller (relayer or native sender) pays, as for the NEP-145 auto-registration deviation.
**Cost if wrong.** A stricter 1-yocto-only rule would make a first `transfer_to_ua` impossible without a separate
storage call; the entry signatures stay, only the deposit check changes.
**Source.** near-algorand Task 4 report; spec §2 row 15, §3.2.
