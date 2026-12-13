### NET-HED-0003 — ED25519 owners pay via mtxExecuteAsOwnerRaw
- old: CR-ADW-2 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0003 · superseded-by: —

**Rule.** An ED25519 owner pays from its `MandateWallet` only through `mtxExecuteAsOwnerRaw`.
**Why.** ERC-1271 runs under STATICCALL and the HIP-632 `isAuthorizedRaw` precompile halts there, so `isValidSignature` cannot cover an ED25519 owner; special-casing the token would add one more Hedera-only path to the signature pipeline for a rare case.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 303.
