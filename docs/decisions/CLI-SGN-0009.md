### CLI-SGN-0009 — Portal and mobile subjects sign with passkeys
- old: R31(client) · status: current · owner: yes · date: 2026-10-03 · normative: clients/signers-clientkeys.md#CLI-SGN-0009 · superseded-by: —

**Rule.** Portal and mobile subjects sign value operations with WebAuthn P-256 passkeys.
**Why.** The client signs and the relayer pays: the server never holds a key to sign for a subject, the only exception being an explicitly delegated, limited custodial or mandate wallet.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 519.
