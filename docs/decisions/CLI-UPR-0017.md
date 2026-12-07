### CLI-UPR-0017 — A whole profile exports and imports as one sealed file
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0017 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0017).) Inside: the profile's store items as sealed today, its index entry, its settings with its chain-profile settings. Never inside: the OS lock, caches. Sealed under a passphrase typed at export with the profile envelope's Argon2id bounds; a typed confirm; import makes a new profile with a new UUIDv7; a file never overwrites an existing profile; the integrity of the whole file bound in the seal; vectors in clientkeys and `ua-rs` before code.
**Status.** BUILT, vectors first (plan UP1, UP2, UP10; commits d0b16db55, e926da791, f17fb2947). UNAUDITED.
**Why.** A profile moves or is backed up in one step, not seed by seed with its settings set again by hand.
**Cost if wrong.** A file that overwrites a live profile, or one changed in transit and accepted.
**Source.** Owner ruling 2026-11-27, spec §16 Q-UP5: export and import of a whole profile as one sealed file are in scope now; content, exclusions, seal, typed confirm, a new UUIDv7 at import, no overwrite, integrity in the seal, vectors later; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §10 (export and import).
