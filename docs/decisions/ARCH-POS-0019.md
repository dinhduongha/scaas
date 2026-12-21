<a id="ARCH-POS-0019"></a>
### ARCH-POS-0019 — Avalanche and Polkadot EVMs join; Arweave stores encrypted files
- old: — · status: current · owner: yes · date: 2026-11-21 · normative: decisions/ARCH-POS-0019.md#ARCH-POS-0019 · superseded-by: —

**Rule.** (1) Avalanche's EVM (C-Chain and Fuji; Avalanche L1s studied) and Polkadot's EVM (Polkadot Hub's pallet-revive and the
parachain EVMs) become chain profiles under the EVM family's rules: one rule on every chain, the deploy condition per contract
(owner 2026-11-09), Glamsterdam before a public chain is deployed ([NET-EVM-0006](../networks/evm.md#NET-EVM-0006)), maximal support
([ARCH-POS-0018](ARCH-POS-0018.md)). (2) Arweave joins as a store of ciphertext only: PqChat messages and images, and the files embedded
in a message or a vault item, encrypted on the client and pushed to Arweave. (3) `scaas-rpc` gains the Avalanche and Polkadot
chain profiles and an Arweave reader and uploader under CLI-RPC-0001..0011. (4) Attachments join the `pqchat-core` round (O9 (b),
[CLI-PQC-0002](../clients/pqchat-core.md#CLI-PQC-0002) on branch `pqchat-core-build`).
**Status.** PLANNED. Research first (the note on the Source line: facts per chain, the ANS-104 format, bundlers, gateways, the `ua-rs` and `scaas-rpc` changes, open questions Q1–Q8); then specs
and plans. Its main finding: no SCaaS contract set deploys on Avalanche C-Chain, Polkadot Hub or Moonbeam today, because each
caps runtime code at 24,576 B and none has the Amsterdam fork.
**Why.** More EVM chains for customers on those ecosystems; a permanent store for encrypted files, which never go on chain
(UA-7 P28: 1 MiB is about 1.6 G state gas).
**Cost if wrong.** Chain profiles and a store module that wait for chain forks; Arweave uploads are public forever with their size, time
and upload key, so the metadata rules of the research note (rotating upload keys, padding, the payer path) must hold.
**Source.** Research [research/2026-11-21-avax-polkadot-arweave.md](../research/2026-11-21-avax-polkadot-arweave.md). Owner 2026-11-21: the EVMs of Avalanche and Polkadot are supported too; message and image storage may also use Arweave;
`scaas-rpc` adds Avalanche and Polkadot EVM and Arweave; images, files and data embedded in a message or in the vault may be
encrypted and pushed to Arweave; and attachments join the `pqchat-core` round. TODO 8i.

Change (owner 2026-11-21, answers to the note's open questions; owner: yes; status: PLANNED): **Q1** wait, as recommended: a draft Avalanche chain profile and its `scaas-rpc` part are written now, contracts deploy when C-Chain has the Amsterdam fork (a contract within the chain's code size deploys earlier, per contract), and, the owner added, Avalanche may serve now as a store path for messages and text, as HCS does on Hedera (a store contract within the chain's limits in PqChat's store list). **Q2** Polkadot Hub first, Moonbeam second. **Q4** UA-7's `url` gains `ar://<id>`. **Q5** uploads paid by an operator payer (credit sharing), small items on the free tier; the client never holds operator credentials, and the payer link between uploads is a stated metadata cost. Controller calls (owner: no): **Q3** the software BLS12-381 path is built and measured, no kind disabled ([ARCH-POS-0018](ARCH-POS-0018.md)); **Q6** size buckets in powers of two; **Q7** Turbo probed with both ed25519 signature types before one is chosen; **Q8** NET-ALL-0025 reworded to the `(chainId, chain_uid)` pair.

Change (owner 2026-12-21, [ARCH-POS-0046](ARCH-POS-0046.md)): **Q3** above is superseded for classical Zether. No software BLS12-381 path is built; an EVM chain without EIP-2537 refuses Zether by name and is no deploy target ([NET-EVM-0006](NET-EVM-0006.md)'s Change of the same day).
