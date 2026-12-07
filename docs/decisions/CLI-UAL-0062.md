<a id="CLI-UAL-0062"></a>
### CLI-UAL-0062 — Owner rulings of the native round, 2026-11-17
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: decisions/CLI-UAL-0062.md#CLI-UAL-0062 · superseded-by: —

**Rule.** The owner's rulings as stated (on the Source line), with their status.
1. (Q1) ua-rs has no Bitcoin, NEAR, Polkadot: add them: the six gaps of TODO 8c. BUILT on `ua-rs-native` (CLI-SGN-0052, CLI-UAL-0044 to CLI-UAL-0047; T0 to T12).
2. (Q2) Polkadot as proposal (b): sr25519 with `substrate-bip39` like polkadot.js, in every backend of the app. BUILT in clientkeys and `ua-rs` (CLI-SGN-0053, CLI-UAL-0046).
3. (Q3) junctions as proposed: the bare mnemonic is the account, junctions an optional per-account setting. BUILT (CLI-SGN-0053).
4. (Q4) code now, do not wait for P6h: the round runs now on branch `ua-rs-native`, independent of `scaas-sdk`; what lands before the pre-freeze tag is in that audit's target, the rest gets the add-on audit. Executed T0 to T12.
The controller's calls of the round are a separate record, CLI-UAL-0063.
**Source.** Owner 2026-11-17: (Q1) ua-rs lacks Bitcoin, NEAR and Polkadot, so add them; (Q2) Polkadot as proposal (b); (Q3) junctions as proposed; (Q4) code it now, without waiting for P6h. TODO 8c; [native spec](../superpowers/specs/2026-11-17-ua-rs-native.md) §1; [plan](../superpowers/plans/2026-11-17-ua-rs-native.md).
