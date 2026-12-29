### CTR-ACC-0080 — Typed owner and mandate structs (OwnerCall, PayUnderMandate, RevokeMandate)
- old: — · status: superseded · owner: yes · date: 2026-10-08 · normative: — · superseded-by: CTR-ACC-0006, CTR-ACC-0007, CTR-ACC-0010

**What it said.** `SmartKeyAccount` and `MandateWallet` each verified their own EIP-712 structs (`OwnerCall(bytes data,uint256 nonce,uint256 validUntil)`, `PayUnderMandate(…)`, `RevokeMandate(…)`) with their own nonce rules.
