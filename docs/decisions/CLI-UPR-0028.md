### CLI-UPR-0028 — The anchor is compared as the keystore's: ahead is a crash and the anchor follows; below, or another hash at the same revision, is a rollback
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0028 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0028).) The anchor holds the generation, each part manifest's revision and hash, and the envelope's new `rev` and hash; a value ahead moves the anchor forward; below, or another hash at the same revision, is `ProfileRollback`; every client writes the anchor file, a client with a keychain also the keychain item, both compared by this rule.
**Status.** BUILT, vectors first (plan UP1, UP5; commits d0b16db55, 22a427755, 74b860488); SPECIFIED: the CLI and the desktop app taking turns on macOS (wave 2). UNAUDITED.
**Why.** The keystore's own anchor uses this rule (`vault/mod.rs` `rolled_back`); "differs from the anchor" raised a rollback at every kill between a write and its anchor, and whenever a client without a keychain and one with it took turns.
**Cost if wrong.** False rollbacks in normal use, which teach the user to accept a real one.
**Source.** Controller call 2026-11-27 on the round-3 Fable review of the user-profiles spec at `9f2ee89b7` (R3-A-1, B N-1); SDK spec §6.3; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §7.2, §19.
