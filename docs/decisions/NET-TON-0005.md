### NET-TON-0005 — TON Connect signData cell envelope
- old: R10-2 · status: current · owner: no · date: 2026-10-03 · normative: networks/ton.md#NET-TON-0005 · superseded-by: —

**Rule.** The subject signs with TON Connect `signData` type `cell`; the contract rebuilds the exact envelope around the `MetaOp` cell and checks `CHKSIGNU` over the envelope cell hash; the seed signer builds the same envelope with `m/44'/607'/i'`.
**Why.** One verification path serves both real TON Connect wallets and the seed wallet.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 25.
