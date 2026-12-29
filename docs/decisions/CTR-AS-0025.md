### CTR-AS-0025 — Every fee leg of a token checks its recipient before effects
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0025 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T26 `f55f43c0` (the `_regFeeTo` seats), T28 `3a0c99fb`; UNAUDITED. Test `test/as/FeeLegs.t.sol`.
**Why.** Codex 1, Fable F-15: `payWithFee`, `mtxWrapOrder`, `mtxPayReceiverFee` and `mtxRelayFee` moved a fee to an unchecked recipient. Owner 2026-11-05: the DEX relayer share is an ordinary credit; a frozen payee cannot pay a receiver fee.
**Cost if wrong.** A frozen or ineligible account receives the token through a fee.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-6, §3.2, the owner's five calls 1 and 2.

Change (owner 2026-11-11, group 3t, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); status: BUILT on `ua-mtx-3t`, UNAUDITED): on kinds 12, 13 the verifier fee is a fee leg: its payee, the current verifier UA, is checked as a fee recipient before effects while the fee is not 0.
Change (owner 2026-12-22; [CTR-GOV-0017](CTR-GOV-0017.md)'s Change of the same day; status: SPECIFIED, nothing built): on the taxed confidential payment the tax account and a non-zero hidden-fee payee are checked as fee recipients before effects, whenever the leg exists (the amount is hidden, so the check does not wait for `fee ≠ 0`).
