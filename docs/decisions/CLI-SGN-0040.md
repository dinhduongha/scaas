### CLI-SGN-0040 — Never sign an EIP-7702 authorization; clientkeys refuses a raw digest without the opt-in
- old: — · status: current · owner: yes · date: 2026-10-30 · normative: clients/signers-clientkeys.md#CLI-SGN-0040 · superseded-by: —

**Why.** Owner rule 2026-10-30 after the EIP-7702 hot-wallet drain: a raw 32-byte digest hides its preimage and may be a
7702 authorization (`keccak256(0x05 ‖ rlp([chainId, address, nonce]))`) that hands the account to a sweeper. clientkeys
`signDigest(key, digest)` signed any 32 bytes; it now throws unless the caller passes `{ allowRawDigest: true }`, and
`signTyped(key, td)` (it hashes the typed data itself, preimage `0x1901 ‖ …`) and `signKeyProof(key, challenge)` are the
signing calls; wallets never sign a 7702 authorization, a type-4 transaction or chain id 0 and offer "clear delegation"
on a `0xef0100…` code. Status: built on `no7702` `b76b168c` (`seed.js`, `seed-signer.js`; test "signing: a raw digest is
refused without the opt-in; signTyped / signKeyProof hash it themselves"). Scope (no7702 review m3, 2026-10-30): the
opt-in guards against integrator mistakes, not against attacker-controlled code (a compromised page already holds the
key); the real defences are EIP-7702 off on the SCaaS chains (NET-EVM-0007) and the contract rules D1–D5.
**Cost if wrong.** Integrators that vendor the bundle must switch from `signDigest` at their next rebuild (migration note
in CLI-SGN-0040).
**Source.** [research/eip7702-audit-2026-10-30.md](../research/eip7702-audit-2026-10-30.md) §9 (E7).
