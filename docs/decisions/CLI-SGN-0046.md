### CLI-SGN-0046 — The scaas Schnorr production nonce is hedged over the 512-bit map
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/signers-clientkeys.md#CLI-SGN-0046 · superseded-by: —

**Why.** No production signer existed for `0x0104` and `0x0105` (Q7). A 256-bit `mod r` map has a bias of about 2.4 bits on bn254 and 1.1 on BLS12-381, enough for lattice key recovery; the signer calls the verifier's one `hashToScalar`, and `Y` is in the hash.
**Cost if wrong.** A nonce rule change regenerates the fixed-`aux` rows.
**Status.** BUILT: clientkeys T1a `1aabd765`, `ua-rs` T3c `b149726b`; `nonceMap` rows and the 256-bit-map mutant killed. UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §3, §14 Q7.
