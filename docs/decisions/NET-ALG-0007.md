### NET-ALG-0007 — Algorand: one account app per deployment; recovery adds a key
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0007 · superseded-by: —

**Rule.** Task 12 pre-flight and choices (controller 2026-10-28, owner may override): the `account` app is deployed
first and shared by every token (inner calls are synchronous); parity with NEAR: key ops 6–12, guardian-signed
`mtx_finish_recovery` (op 11), recovery **adds** a key; start and finish refuse a key already present or a full 8-key
set (owner ruling, metatx-split item 2: fail fast, docs say keep a slot free); records hold key ids and origin hashes;
`verify` is the value-op check (policy applies, fails rather than false; a native wallet signature is outside
`POLICY_PASSKEY_FOR_VALUE`); natives may sign key ops (record opened for the nonce, MBR 63,300 µALGO); guardian none
= the zero holder, checked before the signature; key-op `extra = sha256(ARC-4 tuple)`; records shrink with no refund;
`add_origin` idempotent; rulings m1 (an msig refuses a repeated signing key), m5 (the node refuses `add_key_native` for
the executor), m6 (a LogicSig- or msig-rekeyed address can add keys natively but not remove: NEAR parity, a known
limit), m8 (one `open` event). Status: BUILT (`70d34e8b`, `944ba770`, `9b41463e`).
**Why.** Keys shared by every token mean one key op, not one per token (unlike NEAR).
**Cost if wrong.** The account app is a single dependency of every token in the deployment.
**Source.** near-algorand Task 12 report (choices 1–9), ledger rulings T12.
