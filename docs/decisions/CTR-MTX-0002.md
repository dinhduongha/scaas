### CTR-MTX-0002 — Clone domain: implementation name, version 1, clone verifyingContract, salt chain_uid
- old: R5 · status: current · owner: no · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0002 · superseded-by: —

**Why.** Clones share the implementation name and the one version `"1"`; each clone is its own `verifyingContract` and the domain carries `salt = chain_uid` from the implementation's immutable, so a signature never replays on another token or another chain with the same chain id.
**Cost if wrong.** A shared domain would let a signature move between clones; without the salt it would move between chains that share a chain id.
**Source.** `history/specs/2026-10-03-blockchain-payments-design.md:674`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-4.
Change (2026-10-08): every SCaaS contract on `MetaTxBase` signs in `("SCaaS <Contract>", "1", chainId, contract, chain_uid)`; both structs of a contract share its domain. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-1.
