### CLI-SGN-0007 — Subject-account seed keys use role path
- old: CR-ADW-3 · status: current · owner: no · date: 2026-10-07 · normative: clients/signers-clientkeys.md#CLI-SGN-0007 · superseded-by: —

**Rule.** New seed keys of subject accounts use the role path.
**Why.** The account accepts a secp256k1 key's signature over a raw 32-byte digest, so a seed key that is also the subject's EOA key lets any raw signer for that EOA produce account signatures; mainstream wallets no longer expose raw signing, so the exposure is custom raw signers.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 310.
