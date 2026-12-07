### CLI-TUI-0014 — The clipboard holds public values only, and only when the user turns it on
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0014 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0014).) Off by default; when on, one public value (UA id, address, operation digest) by OSC 52; nothing else.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Controller proposal beside the owner's rule of no secret on the clipboard, agreed by the owner on 2026-11-24; moved out of CLI-TUI-0004 (Fable U14).
**Cost if wrong.** A clipboard write the owner did not want.
**Source.** [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §8, §16 Q-T6; owner 2026-11-24: Q-T6 correct (spec §1 O8).

Change (owner 2026-11-24, the answer to spec §16 Q-T6, on the Source line; owner: yes; status: SPECIFIED): old, a proposal awaiting the owner. New: agreed as recommended (Q-T6 (b)): off by default; when turned on, one public value by OSC 52; a secret never. So a PqVault secret field is not copied in the TUI (spec §5.10): CLI-PQV-0004's copy with a 30 s clear is not offered here. Nothing built. UNAUDITED.
