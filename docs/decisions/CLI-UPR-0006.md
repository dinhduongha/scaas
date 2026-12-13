### CLI-UPR-0006 — A profile is open in at most one instance; instances of different profiles meet only over the network
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0006).) A lock file in the profile's directory; a second instance opening the same profile is refused with `ProfileInUse`. Instances on different profiles work together only over PqChat, Matrix and the node, with no local side channel.
**Status.** BUILT: the instance lock and `ProfileInUse` (plan UP6; commit aa921c1f7); the two-instance PqChat end-to-end test (`pqchat-core` `e2e_two_instances_two_profiles`, plan W8, commit 0f2a3f2f8; local: green on anvil 1.8.5, and on anvil 1.9.0 since 676116204, the fixture's chain carrying its ML-DSA-65 cached-path verify row (review X-1; wave-2 re-review X-4)). UNAUDITED.
**Why.** Two writers of one profile's state, and a local shortcut that tests would take instead of the real paths.
**Cost if wrong.** A corrupted profile store, or two-person chat that works on one machine and fails across two.
**Source.** Owner ruling 2026-11-27, point 4; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O6, §9.
