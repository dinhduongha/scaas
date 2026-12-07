### CLI-TUI-0006 — The user may add named endpoints; the TUI discovers none and shows no full URL
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0006).) One overlay for the CLI and the TUI with separate RPC and gateway lists of `named` endpoints, appended unless marked `first` ("decides"); policy strengthened never weakened; no pinned endpoint removed, no contract, `chain_uid`, token, DEX or verifier changed; fan-out the profile's, on the quote; no discovery (a narrowing of ARCH-POS-0015, proposal); host shown without userinfo, IDN as punycode, or label only; credentials by a file (refused when group- or world-readable) or an env var name.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Follows ARCH-POS-0015 (every RPC consumer takes a list of nodes). The first endpoint decides terminal states (CLI-RPC-0004, CLI-RPC-0009), so where an added one goes matters (Fable U13). A URL may carry a credential (CLI-RPC-0011); a file is less exposed than the environment (U22). No discovery narrows an owner ruling, so it is a proposal (U24).
**Cost if wrong.** A credential on screen; an added endpoint silently becoming the decisive one; a release's strict majority weakened.
**Source.** ARCH-POS-0015, CLI-RPC-0004, CLI-RPC-0005, CLI-RPC-0006, CLI-RPC-0011, CLI-APP-0003; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §7, §10, §18.
