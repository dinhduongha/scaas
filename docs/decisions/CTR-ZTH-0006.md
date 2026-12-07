### CTR-ZTH-0006 — Envelope binding covers envelope fields except data; passed by the ticket
- old: RS2-5 · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0006 · superseded-by: —

**Why.** The envelope binding covers every envelope field except `data` (and now `chainUid`), so a proof cannot be stripped or re-wrapped; the base computes it and passes it to the self-call through the transient ticket instead of `relayed*` functions.
**Cost if wrong.** An unbound proof can be lifted into another envelope with another fee recipient.
**Source.** `history/specs/2026-10-03-zether-design.md:592`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-2.1, §7.
Change (2026-10-08): `MetaTransaction` has no `to`/`value`, so the binding drops them: `(tag, chainid, chainUid, token, from, batch, nonce, validUntil, mode, canonRelayer, fee, canonFeeRecipient)`. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-10.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R35; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): on tokens the relayed proof binding of the merged entries is the UA binding for every subject: `TAG_UA_ENVELOPE = keccak256("SCAAS-ZETHER-UA-ENVELOPE-V1")` over `UAMetaTransaction`, `from` as `bytes32` (a native id zero-padded); the contract computes it and `zether-prover` binds it. `executeMetaTransaction` keeps the address binding (R3).
