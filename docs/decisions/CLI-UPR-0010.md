### CLI-UPR-0010 — The profile id is stable, names the directory and never leaves the device
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0010 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0010).) Made once, never changed; names the profile's directory and its keychain items; the user-given name is only a label, a rename keeps the id; never on chain, in a job, a request, a message, a log, an error, an event or a backup; not derived from any seed, key or name.
**Status.** BUILT (plan UP6, UP10; commits aa921c1f7, f17fb2947). UNAUDITED.
**Why.** A rename must not move data; an id that left the device or came from a seed would link the profile to its UAs.
**Cost if wrong.** A gateway or homeserver links a machine's profiles, or a rename loses a profile's data.
**Source.** Controller call 2026-11-27 (the owner asked for an id; the version is CLI-UPR-0009); [spec](../superpowers/specs/2026-11-27-user-profiles.md) §4.

Change (controller call 2026-11-27, the Fable review of `06d9843d5`, G12 (C-15), G15; owner: no, owner may veto; status: SPECIFIED): old, the id never left the device, nothing said of its path to the client; new, an envelope whose id differs from its directory is refused; the id reaches the client only in `UserProfileInfo` (its `Debug` redacted) to name keychain items, and the client keeps it out of third-party logs. Why: the app names keychain items by the id, and matrix-rust-sdk logs paths. Source: controller call 2026-11-27 on the Fable review of the user-profiles spec at `06d9843d5`; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §19.
