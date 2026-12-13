### CTR-ZTH-0021 — Zether envelopes use the base's ERC-1271 cap by codehash
- old: RS2-21 · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0021 · superseded-by: —

**Why.** Zether envelopes get the same codehash-based ERC-1271 cap as every token of the base (400 k for `SmartKeyAccount` clones).
**Cost if wrong.** An uncapped check lets contract wallets grief relayers; a 50 k cap fails every passkey account.
**Source.** `history/specs/2026-10-03-zether-design.md:664`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-9.
