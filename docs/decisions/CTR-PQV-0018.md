### CTR-PQV-0018 — PqVaultCreate carries uint8 groupMode, fixed at creation, 0 only, as PqChat's CTR-CHAT-0025
- old: — · status: current · owner: no · date: 2026-11-23 · normative: contracts/pqvault.md#CTR-PQV-0018 · superseded-by: —

**Rule.** (Summary; normative [pqvault.md](../contracts/pqvault.md#CTR-PQV-0018).) Controller call 2026-11-23 on the owner's PqChat ruling (CTR-CHAT-0025), one rule for both apps of the shared base: `PqVaultCreate` gains `uint8 groupMode` as its last field, fixed at creation, 0 only in this release (`PqVaultModeUnsupported`); apart from the vault's `mode` (CTR-PQV-0017).
**Status.** BUILT on branch `pqchat-sigs`, UNAUDITED. The `PqVaultCreate` typehash `0xb5e6f0323db4eb92065a67dedef66888c5936a3fda2508c66728db676184d587` -> `0xa81afc5c34e93b0250095251a73b625a97fb14fa58780806d5a1916a32ef53f9`.
**Why.** The group code is shared; a vault's group protocol is named the same way and kept stable across releases.
**Cost if wrong.** One word per vault; the owner may drop it from PqVault.
**Source.** controller call 2026-11-23 (the owner's ruling for PqChat, relayed); the owner may override.
