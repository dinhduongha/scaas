### CLI-SGN-0044 — Seal is single-use HPKE-like; a container carries the sender's `UASig` under an off-chain purpose
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/signers-clientkeys.md#CLI-SGN-0044 · superseded-by: —

**Why.** Seal AEAD (Q5): AES-256-GCM with a single-use key and a zero nonce, available in WebCrypto; GCM-SIV adds nothing when the key is never reused. `scaas.ua.purpose.seal.v1` (MD-10) is off-chain, so no contract list changes and no contract ever accepts a container signature. `sender.auth` is a full `UASig`, so an `msig` sender signs in the minimal form (owner 2026-11-05).
**Cost if wrong.** A container format change regenerates `seal.json` and every reader.
**Status.** BUILT: clientkeys T1b `f770b6b6`, `ua-rs` T8 `1da36807`, T9 `6e092199`, the existing device's `link_seal` `69a6ad74`. As built the purpose sits outside `PURPOSES` as `seal_purpose_tag()` (clientkeys `SEAL_TAG`); MD-10's text said `PURPOSES` with a mark. UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §6.3, §14 Q5; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) MD-10.
