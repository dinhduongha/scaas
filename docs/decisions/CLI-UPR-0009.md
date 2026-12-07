### CLI-UPR-0009 — A profile's id is a UUIDv7
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0009 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0009).) The id is a UUIDv7. Consequence, stated: its timestamp gives each profile's creation time to the millisecond, hidden ones included, to anyone who can list the profile root.
**Status.** BUILT (plan UP1, UP6; commits d0b16db55, aa921c1f7; `vectors/profile/ids.json`). UNAUDITED.
**Why.** The owner's ruling; the creation-time disclosure is covered by CLI-UPR-0013's limit (hidden from the list, not deniable on disk).
**Cost if wrong.** A stolen disk dates every profile.
**Source.** Owner ruling 2026-11-27: a profile's id is a UUIDv7; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O9, §4, §14.
