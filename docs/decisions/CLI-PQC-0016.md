### CLI-PQC-0016 — Strict majority for the control-plane reads is an explicit option, never forced
- old: — · status: current · owner: yes · date: 2026-11-23 · normative: clients/pqchat-core.md#CLI-PQC-0016 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0016).) Owner 2026-11-23 (CTR-CHAT-0023 point 3, (d) as an option): the SDK and `pqchat-core` expose strict majority (CLI-RPC-0005, CLI-RPC-0006) for PqChat's control-plane reads as an explicit option, not forced. Built as `PqChatConfig.agreed_reads` (default `false`), the SDK's `AppCore::read_app_agreed` and scaas-rpc's `EvmPool::read_at_block_agreed`, the agreed read whatever the list's policy; the trusted `IPqChat` reads only (controller call, the owner may override).
**Status.** BUILT on branch `pqchat-sigs`, UNAUDITED.
Change (controller call 2026-11-23, TODO 8b-8 (3); owner may override): the `AppCore` surface, `read_app_agreed` included, stays unbound in the generated bindings (`binding_list.rs`): app cores are Rust in the app's one library (CLI-SDK-0019), the bindings expose the default features only (CLI-SDK-0033), and `read_app` / `read_app_plain` are unbound too; its one both-ways surface is the CLI command `app-core read-app-agreed`.
**Why.** The defence where a kept signature is not enough: a `none` home, or an `msig` author whose structure is a registry read.
**Cost if wrong.** A read refused on a list of one endpoint (`Argument`), or reads served by one endpoint where the user wanted several to agree.
**Source.** owner 2026-11-23 (relayed by the controller); [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §13 O11.
