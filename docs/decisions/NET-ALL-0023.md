### NET-ALL-0023 — Sui/Solana wallet signatures readable, passkey-first
- old: CR-WSF-1 · status: current · owner: no · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0023 · superseded-by: —

**Rule.** Solana and Sui wallet-key signatures: no blind blobs; origin binding through the passkey path or an opt-in account policy.
**Why.** Solana `signMessage` and Sui `signPersonalMessage` wallets write no requesting origin into the signed bytes, so any origin line a contract checked could have been written by the phishing page itself; a readable text rebuilt on chain at least lets the wallet show what is being paid, as with any wallet transaction on that page.
**Source.** [history/specs/round3-wallet-signing-formats.md](../history/specs/round3-wallet-signing-formats.md) line 343.
Change (2026-10-08): the readable text is rebuilt from the `MetaTransfer`; a `MetaCall` renders its function, argument hash, network, expiry and digest, and clients decode the arguments before signing. Source add: `history/specs/2026-10-08-nonevm-metacall-design.md` §4.
Change (2026-11-02, typed-signing CD; owner 2026-10-31, one rule (owner 2026-10-25); status: documented; the `main` merge commit is added when it lands): the EVM family's readable form is the typed EIP-712 struct of each operation (named structs and portable records); other families keep their readable forms and hash the portable records byte-identically; `0x0108` in MetaMask stays not built.
