### CLI-UPR-0003 — A machine holds many profiles, each its own data directory
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0003 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0003).) Each profile directory holds its encrypted store (many seeds, many native secret keys, hidden sets), its chat and vault state and its own settings, its chain-profile settings included.
**Status.** BUILT: a directory per profile with its keystore, `sdk.state`, settings and parts (plan UP5, UP6, UP10; commits 74b860488, aa921c1f7, f17fb2947); pqchat-core's store adapter, `ProfileStore` over `UserProfile::pqchat_part` (plan W1; commits 81f80d238, 5934d8267; pqchat-core `tests/profile_store.rs`); pqvault-core has no adapter (no store or cache of its own; plan W1, open point 4). UNAUDITED. (Tag corrected by review B-11, F-11, 2026-11-29.)
**Why.** Several people or roles on one machine and one OS account.
**Cost if wrong.** One person's seeds, chats or endpoints visible to another.
**Source.** Owner ruling 2026-11-27, point 1; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O3, §5.
