### CTR-DEX-0012 — Managed market venue contract and arbiter
- old: R214(contract) · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0012 · superseded-by: —

**Why.** A managed market is an `SCaaSDex` instance whose admin is the venue operator's multisig; the regulated token's own checks arbitrate on chain, and a settlement that slipped through intake fails alone.
**Cost if wrong.** Mixing managed rules into the open DEX would gate everyone.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:176`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-8.3.
