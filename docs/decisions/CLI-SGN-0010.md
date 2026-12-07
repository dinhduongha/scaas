### CLI-SGN-0010 — Zether keys from seed, own paths
- old: R33(keys) · status: current · owner: yes · date: 2026-10-03 · normative: clients/signers-clientkeys.md#CLI-SGN-0010 · superseded-by: —

**Rule.** Zether confidential keys come from the same seed on their own paths.
**Why.** Signing keys and the ElGamal key are separate custody: leaking a signing key must not reveal balances and leaking the confidential key must not authorise transfers, so the confidential key never shares a scalar with any signing key. Owner ruling.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 521.
Change (2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; M13): the "Why" clause "leaking the confidential key must not authorise transfers" does not hold for the classical Zether UA and is superseded: transfer, unshield and burn authenticate by the proof alone and `x` signs the UA-ledger writes, so a leaked `x` loses the funds and the privacy together (accepted, [CTR-UA-0030](CTR-UA-0030.md)). The rule is unchanged: `x` keeps its own derivation path and never equals a signing scalar.
