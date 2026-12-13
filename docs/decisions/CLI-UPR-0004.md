### CLI-UPR-0004 — Each profile is protected separately; opening one unlocks nothing of another
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0004 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0004).) Its own passphrase and KDF parameters; an optional biometric unlock, opt-in (PqVault's O7 (b) pattern); no key shared between profiles.
**Status.** BUILT: each profile's own data key, passphrase wrap and KDF parameters (plan UP1, UP2, UP6, UP7; commits d0b16db55, e926da791, aa921c1f7, 86e1192a8); the biometric unlock as platform unlock in the SDK (plan W3; commit bffd53a64; the SDK's `g6_*`), Rust-only until W7. UNAUDITED. (Tag corrected by review F-11, 2026-11-29.)
**Why.** A profile is a separate person's or role's data.
**Cost if wrong.** One passphrase or one biometric opens every profile.
**Source.** Owner ruling 2026-11-27, point 2; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O4, §7.
