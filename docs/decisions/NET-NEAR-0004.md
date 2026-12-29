### NET-NEAR-0004 — NEAR msig: at most 12 members; a near-account member counts only as the predecessor
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0004 · superseded-by: —

**Rule.** `msig` (kind 288) is verified in the token from its key data (`u16 threshold ‖ u16 count ‖ count × (u16
kind ‖ id ‖ u16 weight)`, big-endian, ids strictly increasing, weights > 0, 0 < threshold ≤ total weight). Members:
`near-account` (`0x0017`, id per accounts.md §1.6), ed25519, secp256k1, webauthn-p256; no nested msig. A
`near-account` member's weight counts only when its id equals `native_id(predecessor)`; a signature offered for that
member is refused. `MSIG_MAX_MEMBERS` = floor(250 Tgas / 20.005 Tgas per P-256 verify, Task 1 log) = 12: the worst
call, a `relay_fee_<entry>` with a 12-passkey msig entry auth and a passkey payment, is 12 × 20.005 + 20.005 + 2.3
(the rest of Task 1's two-passkey wrapper model, 42.271 − 2 × 20.0) ≈ 262 Tgas < 300 Tgas (ruling R1; Task 9 measures
it: 266.826 Tgas, `smartcontracts/near/runs/2026-10-29-t19-fix4.txt`). The cap is stated in near.md §3. Status: BUILT (near-algorand Task 5, commit `fa81e0a2`).
Controller call 2026-10-28, owner may override.
**Why.** The contract cannot read access keys (spec §3.3); 12 keeps the costliest relayed msig call inside one
transaction's 300 Tgas without assuming a chain's own higher limit (spec §3.5).
**Cost if wrong.** A larger cap needs cheaper P-256 or a smaller per-member mix; the constant and the Task 9 test
change.
**Source.** near-algorand Task 5 report; `smartcontracts/near/runs/2026-10-28-p256-spike.txt`; spec §3.3, §3.5.
