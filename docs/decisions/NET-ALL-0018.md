### NET-ALL-0018 — Tender on EVM and Hedera first
- old: R188 · status: current · owner: yes · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0018 · superseded-by: —

**Rule.** The sealed-bid tender ships on EVM and Hedera first
**Why.** The tender verifies no signature, so the same bytecode runs on Hedera's smart contract service without a Hedera child, and Hedera-native bidders are handled by the deposit token; the other families need native designs.
**Source.** [history/specs/2026-10-06-tender-sponsorship-shredding.md](../history/specs/2026-10-06-tender-sponsorship-shredding.md) line 121.
