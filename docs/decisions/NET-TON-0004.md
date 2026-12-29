### NET-TON-0004 — Compact Tact Jetton with meta-tx wallet
- old: R10-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/ton.md#NET-TON-0004 · superseded-by: —

**Rule.** The token is a compact Tact rewrite of a TEP-74 Jetton (`ScaasJettonMaster` + `ScaasJettonWallet`) whose wallet adds `pubkey`, `passkey` and a `lanes` table; no off-the-shelf jetton is used.
**Why.** The wallet must verify meta-transactions (NET-ALL-0002), and keeping the TEP-74 opcodes and getters lets wallets and explorers read it.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 24.

Change (owner 2026-11-29; owner: yes; status: round `ton-tolk`, branch held): the compact TEP-74 jetton (`ScaasJettonMaster` + `ScaasJettonWallet`, with `pubkey`, `passkey` and `lanes`) is written in Tolk, not Tact, ported 1:1 with the TEP-74 opcodes and getters kept; its one intended byte change is the flattened one-cell wallet storage layout. The full ruling, the order and the controller calls: [NET-TON-0001](../networks/ton.md#NET-TON-0001)'s Change of 2026-11-29.
