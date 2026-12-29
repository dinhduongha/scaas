### NET-HED-0015 — Hedera ED25519 needs a raw signer
- old: CR-WSF-2 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0015 · superseded-by: —

**Rule.** Hedera ED25519 subjects need a raw signer.
**Why.** The contracts accept raw ED25519 over the 32-byte EIP-712 digest only, and HashPack or WalletConnect `hedera_signMessage` adds the HIP-820 prefix, which `isAuthorizedRaw` cannot verify, so those wallets cannot sign meta-transactions for ED25519 accounts.
**Source.** [history/specs/round3-wallet-signing-formats.md](../history/specs/round3-wallet-signing-formats.md) line 363.
