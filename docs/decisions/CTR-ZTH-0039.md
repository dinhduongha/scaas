### CTR-ZTH-0039 — No on-chain attestation of a disclosed amount
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0039 · superseded-by: —

**Why.** `attestTransferAmount` and `AmountAttested` are removed; `verifyTransferAmount` stays a view that any contract can call, and a contract that needs an on-chain trace records the result itself.
**Cost if wrong.** An attestation event is a public, irrevocable record that a party disclosed an amount; keeping it forces that trace on every user of the check.
**Source.** `history/specs/2026-10-08-zether-multi-recipient-design.md` §2 (Z9), §5.
