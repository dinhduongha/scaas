### NET-HED-0004 — Hedera = Solidity on HSCS + HIP-632
- old: R63 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0004 · superseded-by: —

**Rule.** Hedera is the EVM family on the Hedera Smart Contract Service: the same Solidity contracts behind a Hedera JSON-RPC relay, plus HIP-632 for ED25519 accounts; the payer-sponsored path is not used.
**Why.** The payer-sponsored path is a transaction from the subject's own Hedera account, which is exactly the subject lock NET-ALL-0002 forbids; running the existing Solidity contracts on HSCS reuses all of them unchanged. The first wording of this ruling, "reuse SubjectAccount/pipeline on Hedera", was narrowed by the Hedera design: there is no `SmartKeyAccount` and no EVM pipeline on Hedera, because native Hedera accounts already rotate keys and the relayer runs `lane_runner`.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 536.
