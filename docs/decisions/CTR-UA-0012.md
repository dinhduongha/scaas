### CTR-UA-0012 — Tagged message for every derived-UA signature
- old: R301 · status: current · owner: no · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0012 · superseded-by: —

**Why.** Every derived-UA signature is over a tagged message with kind and purpose, so cross-kind and cross-purpose replay die at the hash; native signers sign EIP-712 `UAAuth`, never a raw hash.
**Cost if wrong.** One extra keccak (~60 gas).
**Source.** `history/specs/2026-10-06-universal-account-design.md:188`
