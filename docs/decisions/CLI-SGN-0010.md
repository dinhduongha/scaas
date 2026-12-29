### CLI-SGN-0010 — Zether keys from seed, own paths
- old: R33(keys) · status: current · owner: yes · date: 2026-10-03 · normative: clients/signers-clientkeys.md#CLI-SGN-0010 · superseded-by: —

**Rule.** Zether confidential keys come from the same seed on their own paths.
**Why.** Signing keys and the ElGamal key are separate custody: leaking a signing key must not reveal balances and leaking the confidential key must not authorise transfers, so the confidential key never shares a scalar with any signing key. Owner ruling.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 521.
