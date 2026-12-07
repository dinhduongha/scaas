<a id="ARCH-POS-0002"></a>
### ARCH-POS-0002 — Family taxonomy
- old: owner:2026-10-06:families · status: current · owner: yes · date: 2026-10-06 · normative: decisions/ARCH-POS-0002.md#ARCH-POS-0002 · superseded-by: —

**Rule.** SCaaS supports six families; a family is a group of chains that share one contract code base and one node
adapter: `evm` (EVM chains, including Hedera), `cosmos` (CosmWasm), `soroban` (Stellar and Pi Network), `move` (Aptos
and Sui), `ton` and `solana`. A chain is keyed `chain_key = family:network`. This replaces the earlier list of
"Six ecosystems" (EVM, Hedera, GRAM, Sui, Soroban, Cosmos).
**Why.** Hedera runs EVM contracts and shares the EVM code base and signer, so it is not a family of its own; Aptos and
Sui share the Move language but not their object models, so they are one family with two adapters; Aptos and Solana
were added by the owner. A taxonomy by code base matches how contracts, adapters, tests and the availability matrices
are organized ([networks/README.md](../networks/README.md)).
**Cost if wrong.** Counting by ecosystem duplicates the EVM rules for Hedera and hides that one Move fix must be made
twice.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) line 92; [history/blockchain.md](../history/blockchain.md) line 17.
