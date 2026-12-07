### CTR-GEN-0006 — CREATE2 deployer with a fixed salt for every contract
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/README.md#CTR-GEN-0006 · superseded-by: —

**Why.** The owner moved every deployment (implementations, factories, registries, DEX) to a deterministic CREATE2 deployer: addresses follow from init code, so contracts with a `chain_uid` constructor argument (and their clones and accounts) differ per chain, and others share one address everywhere; safety rests on the salted digests, not on addresses.
**Cost if wrong.** CREATE addresses depend on deployer nonces and drift between chains and redeploys.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §2 A11, §3 MG-4.
