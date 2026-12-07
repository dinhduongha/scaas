### CLI-SGN-0029 — One key one purpose: wallet layer
- old: R298(1) · status: current · owner: yes · date: 2026-10-06 · normative: clients/signers-clientkeys.md#CLI-SGN-0029 · superseded-by: —

**Why.** ECDSA and Schnorr over one secp256k1 key leak through nonce relations; a Schnorr signing oracle on an ElGamal key is a decryption-adjacent oracle; untagged digests replay across protocols. Owner decision.
**Source.** [history/specs/2026-10-06-universal-account-design.md](../history/specs/2026-10-06-universal-account-design.md) line 166.
Change (2026-11-08, owner; status: PLANNED, plan `ua-rs-sign` T20c): **an imported native key may register and sign as the
derived kind of its own scheme** (CTR-UA-0006's "a MetaMask key registers `secp256k1`"): a secp256k1 secret as `secp256k1`
(0x0108), an ed25519 seed as `ed25519` (0x0102), id `keccak256(TAG(kind) ‖ key_data)`, a separate account from the native id.
Only that kind: never a second scheme on the key (`bip340`, Schnorr; the registry's `UAKeyInUse` refuses it too), and still no
generic sign-this-digest call: `ua-rs` builds `ua_msg` from the typed fields itself. Replaces the spec §8.3 clause "refused for
any UA kind" for those two kinds only. **Not pursued (owner 2026-11-08):** a one-member `msig` over a native EOA as the way to keep
the key only in a browser wallet: one `msig` per user costs more gas on every operation, and a native EVM member signs only where
its family verifies it, while a single-key `0x0108` / `0x0102` UA is verified on every family. (Neither path holds a KEM key:
only the PQ signature kinds do, CTR-UA-0032; a sealed-message user, `PqChat` included, needs a PQ-kind UA from the seed.)
**Also owner 2026-11-08 (as recommended):** `BackupPayload.manifest` gains `importedUas` after `entries`, written only when not
empty, so every earlier vector row keeps its bytes; the imported key's native raw-digest call (`AllowRawDigest`, CLI-SGN-0022,
CLI-SGN-0040) stays, because the native envelopes of Cosmos, Hedera and the ed25519 networks need it, and its risk (a raw-digest
signer can sign a `ua_msg`, the S23 class) is written beside S23 in `accounts.md` with T20c's docs.
**Source.** owner 2026-11-08: asked whether ua-rs-sign gets a task to register the derived kind (0x0108 / 0x0102) of a key imported into the wallet: yes.
