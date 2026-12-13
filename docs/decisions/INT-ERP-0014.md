### INT-ERP-0014 — ERP verifies G… ed25519 via OpenSSL
- old: R8-6 · status: current · owner: no · date: 2026-10-03 · normative: integration.md#INT-ERP-0014 · superseded-by: —

**Rule.** The ERP verifies Stellar `G…` ed25519 through OpenSSL.
**Why.** `cryptography` is already a dependency of the custody code (INT-ERP-0008) and replaces a pure-Python ed25519; a multisig account or a changed signer may make the master signature insufficient, which node simulation decides.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 193.
