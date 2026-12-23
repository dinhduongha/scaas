### CLI-SGN-0089 — What a group's cosigner is shown of a hidden PQZ amount: checked from the sender's seed when it holds the group's PQZ key, else the building member's word, flagged
- old: — · status: current · owner: no · date: 2026-12-23 · normative: clients/signers-clientkeys.md#CLI-SGN-0089 · superseded-by: —

**Rule.** (Summary; normative [signers-clientkeys.md](../clients/signers-clientkeys.md#CLI-SGN-0089).) No signed word of an `msig`'s op 1, op 7 or hidden deposit on a PQZ token holds an amount. A cosigner whose handle holds the group's PQZ key derives each leg again from the sender's encryption seed, recovers its digits, re-encrypts and compares, and is shown the checked amount; a leg that does not compare is refused with nothing signed. A cosigner without that key is told, by a flag in its terms, that the amount is the building member's word, and never sees it as checked.
**Status.** SPECIFIED; nothing built (no check and no flag for op 1 and op 7 today; the hidden deposit's with the PQZ pool's signer round). UNAUDITED.
**Why.** A building member could state one amount in a proposal and encrypt another; the cosigners' signatures cover the ciphertexts either way.
**Cost if wrong.** A cosigner approves a transfer or a deposit of an amount it was never shown, or takes an unchecked amount for a checked one.
**Source.** Controller call of 2026-12-23 (the owner may override), from the reading of the PQZ pool's custody rules ([PQP-0112](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)); no oracle by [ARCH-POS-0013](ARCH-POS-0013.md).
