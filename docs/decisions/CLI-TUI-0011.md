### CLI-TUI-0011 — Release profiles are integrity-pinned; a profile file from the command line exists only in a development build, under a banner
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0011 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0011).) Profiles compiled in or pinned by digest, a mismatch refused; `--profiles` only with the feature `dev-profiles`, every screen and the review bannered with the file's digest.
**Status.** BUILT on branch `scaas-tui` (plan T1 `9b28552a4`); the same question is put to the CLI (SDK §20). UNAUDITED.
**Why.** Fable U4: every trust mark the TUI shows (listed tokens, DEXes, verifiers, `default` endpoints that may serve a decryption read alone, gateways, finality) rests on the profile; a file named on the command line pins nothing (CLI-SDK-0015: "never fetched and trusted").
**Cost if wrong.** A profile from a support chat puts an attacker's node first as `default` under the real chain key.
**Source.** CLI-SDK-0015, ARCH-POS-0015; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §10, §18.
