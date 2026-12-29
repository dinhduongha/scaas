### NET-APT-0014 — Pure-Move P-256 passkey verifier
- old: RS11-14 · status: current · owner: yes · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0014 · superseded-by: —

**Rule.** Aptos passkeys are WebAuthn P-256 verified by the pure-Move `scaas::p256`.
**Why.** Move has no P-256 verify callable from contracts (P-256 is checked only at the transaction-authenticator layer), and the owner chose a pure-Move verifier over native passkey accounts or no passkeys; it is a separate, unaudited module so a native verifier can replace it.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 672.
