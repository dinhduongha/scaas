### CTR-MTX-0014 — EIP-712 typed data, not personal_sign
- old: UD:§4 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/metatx.md#CTR-MTX-0014 · superseded-by: —

**Why.** EIP-712 typed data is what wallets display; `personal_sign` of a hash shows the user nothing they can check. The first committed code hashed with `toEthSignedMessageHash()` (`personal_sign`) while the design sketch signed with `wallet._signTypedData(domain, types, data)` (EIP-712); the design was right and the code was changed.
**Cost if wrong.** Users would sign blind hashes, the precondition for drain attacks.
**Source.** `research/_USER-DECISIONS.md:206`
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R6; status: holds; the real-wallet display test (Q5, T20) is owner-assisted and not recorded yet): still typed data, every field named, no blind hash; for an EOA the fields the spec's §6 lists go from `address` to `bytes32` (a 32-byte word with 12 leading zero bytes) on token paths; an unbound `relayer` / `feeRecipient` is signed as 0 and shown as unbound.
