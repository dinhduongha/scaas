### NET-NEAR-0005 — NEAR POLICY_PASSKEY_FOR_VALUE set by a set_policy key-op action
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0005 · superseded-by: —

**Rule.** The subject record carries `policy: u8`; bit `POLICY_PASSKEY_FOR_VALUE` = 1 (NET-ALL-0023 item 3). It is set
or cleared by the key-op action `set_policy`, entry `mtx_set_policy(op, auth, policy)` (+ `mtx_set_policy_check`): no
new op code — op code 10 (`OP_SET_GUARDIAN`, the account-settings key op), signed parameters `[KEYOP_SET_POLICY = 6,
policy]` (action byte ‖ policy byte, bound by `extra = sha256(…)`, as Solana's `SET_POLICY` key op), the signer's key
nonce consumed. Any current key may sign it, a wallet key included; unknown bits are refused. Enforcement on value ops
(pay, trade, mandate setup) is Task 6 (ruling R8); key ops stay open to wallet keys. Status: BUILT (near-algorand
Task 5 fix 1, commit `b9b5420e`). Controller call 2026-10-28, owner may override.
**Why.** NET-ALL-0023 sets the bit "by a key operation" (Solana `SmartKeyAccount.policy`, Sui `Keys.policy`); the op
codes 0–15 are fixed for both families. The preimages cannot collide: Borsh `Option<Holder>` (set_guardian) starts
with 0 or 1, set_policy params start with 6; each entry checks its own preimage. The readable-text renderer (Task 21)
must read the params to tell set_policy from set_guardian under op 10.
**Cost if wrong.** A dedicated op code: a vector regeneration and one entry's op check.
**Source.** near-algorand Task 5 report (fix 1); docs/networks/README.md NET-ALL-0023.
