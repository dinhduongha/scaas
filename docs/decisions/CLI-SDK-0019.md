### CLI-SDK-0019 — App cores sit above the SDK: they depend on it, it names none of them, one Rust library per app
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0019 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0019).) Owner 2026-11-17, R13 (the dependency reversed): `scaas-sdk` is the generic platform; app cores (`pqvault-core`, any third party's) depend on it and the SDK knows nothing about PqVault; R14: `pqchat-core` too. An app core depends on the SDK's feature `app-core` and on nothing below it that touches a key or a node; scaas-app links the SDK and its app cores in its one library `app-core-rust` (features `native-core`, `scaas`, `pqchat`, `pqvault`; its contract section 12).
**Status.** BUILT on the SDK's side (plan T21, commit 60ad0a106; `tests/app_core.rs` `no_app_core_below_the_sdk`); `app-core-rust` is scaas-app's. UNAUDITED.
**Why.** One platform any app core uses, SCaaS's own as well as a third party's; the SDK keeps no app's logic.
**Cost if wrong.** A generic surface too weak for an app core, which then stays inside the SDK (CLI-SDK-0020).
**Source.** owner 2026-11-17 (relayed by the coordinator); [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §1 (R13, R14), §12.1, §16.2; the pqvault spec's revision 4.

Change (owner 2026-11-22, CLI-PQV-0013 (3); status: BUILT, UNAUDITED): the SDK names PqVault in two thin signing calls, `AppCore::sign_pqvault_record` and `AppCore::verify_pqvault_record`, as it names PqChat's records; it holds no PqVault logic beyond these two signing calls, and all vault logic stays in `pqvault-core`.

Change (coordinator, 2026-11-17, the Fable review r2 of 2026-11-17 (`scratchpad/pqvault-review/20261117-17-fable-fable-high-spec-r2.md` in the pqvault worktree, kept outside the tracked files), finding R8; status: SPECIFIED; the owner sees the wording since it touches how R14 is recorded): old, "the SDK has no module, feature, type, error or event named after an app"; new, the SDK names no app **core** and holds no app **logic**; the record types of SCaaS contracts (`PqChat`'s among them, behind `pqchat-records`) are named typed SDK entries as every SCaaS contract's are.

Change (owner 2026-11-17, relayed by the coordinator; owner: yes; status: SPECIFIED): the review r2 R8 wording above is **accepted by the owner**: the SDK names no app core and holds no app logic, and it holds named, typed signing entries for SCaaS contracts' record types (`PqChat`'s behind the feature `pqchat-records`).
