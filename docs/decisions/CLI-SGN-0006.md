### CLI-SGN-0006 — WalletConnect is a seam behind a flag
- old: R21 · status: current · owner: no · date: 2026-10-03 · normative: clients/signers-clientkeys.md#CLI-SGN-0006 · superseded-by: —

**Why.** The SDK is ~400 KB, needs a pinned version + SRI, cannot be tested in offline CI, and a third-party script inside a payment page is supply-chain surface.
**Cost if wrong.** mobile wallets need a small add-on that registers the factory (pinned `@walletconnect/ethereum-provider` + SRI) first. The same holds for Hedera HashPack (also a seam) and the TON Connect HTTP bridge.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 192.
