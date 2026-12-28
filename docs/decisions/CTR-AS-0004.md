### CTR-AS-0004 — Forced transfer only against a recorded order
- old: R203 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0004 · superseded-by: —

**Why.** A forced transfer requires a recorded order, so it leaves an auditable reason on chain.
**Cost if wrong.** Unrecorded forced transfers are indistinguishable from theft.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:94`

Change (owner 2026-12-27; owner: yes; status: BUILT, UNAUDITED, tests `smartcontracts/evm/test/as/Record.t.sol`, `test_orderFromState` there and in `as/confidential/`): the order record stores `orderId`,
`documentHash` when one was given, and the `reasonRef` of its revocation, and its view returns them; "both only in the
event" no longer holds. `documentHash` is optional: 0 means none was given, the order is recorded and its word is not
written; `orderId` stays required, since `recordId` is its hash with the two parties. The signed struct and its
typehash do not change ([ARCH-POS-0049](ARCH-POS-0049.md),
[spec](../superpowers/specs/2026-12-27-payment-from-state.md), PFS-0020 to PFS-0022).
