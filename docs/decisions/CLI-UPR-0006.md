### CLI-UPR-0006 — A profile is open in at most one instance; instances of different profiles meet only over the network
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0006).) A lock file in the profile's directory; a second instance opening the same profile is refused with `ProfileInUse`. Instances on different profiles work together only over PqChat, Matrix and the node, with no local side channel.
**Status.** BUILT: the instance lock and `ProfileInUse` (plan UP6; commit aa921c1f7); SPECIFIED: the two-instance PqChat end-to-end test (wave 2). UNAUDITED.
**Why.** Two writers of one profile's state, and a local shortcut that tests would take instead of the real paths.
**Cost if wrong.** A corrupted profile store, or two-person chat that works on one machine and fails across two.
**Source.** Owner ruling 2026-11-27, point 4; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O6, §9.
