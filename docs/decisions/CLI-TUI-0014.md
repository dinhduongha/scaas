### CLI-TUI-0014 — The clipboard holds public values only, and only when the user turns it on
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0014 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0014).) Off by default; when on, one public value (UA id, address, operation digest) by OSC 52; nothing else.
**Status.** BUILT on branch `scaas-tui` (plan T6 `51bd54718`, T7). UNAUDITED.
**Why.** Controller proposal beside the owner's rule of no secret on the clipboard, agreed by the owner on 2026-11-24; moved out of CLI-TUI-0004 (Fable U14).
**Cost if wrong.** A clipboard write the owner did not want.
**Source.** [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §8, §16 Q-T6; owner 2026-11-24: Q-T6 correct (spec §1 O8).

Change (owner 2026-11-24, the answer to spec §16 Q-T6, on the Source line; owner: yes; status: BUILT on branch `scaas-tui` (plan T6 `51bd54718`), UNAUDITED): old, a proposal awaiting the owner. New: agreed as recommended (Q-T6 (b)): off by default; when turned on, one public value by OSC 52; a secret never. So a PqVault secret field is not copied in the TUI (spec §5.10): CLI-PQV-0004's copy with a 30 s clear is not offered here. Built since, UNAUDITED.

Change (controller calls of scaas-tui plan T6; owner: no; status: BUILT on branch `scaas-tui` (`51bd54718`), UNAUDITED): with `clipboard = true` the key `y` copies, by OSC 52 written by the event loop, the selected account row's id (a UA id or an address) on the accounts list and its receive view, and the selected operation's id on the activity list (the SDK's operation id); off, `y` is not bound on any screen's footer and does nothing. The copied value has its own type (`vm::Public`), built only from an account row or an activity row, so no field, passphrase or word can reach it (a compile-fail test); in a field `y` is input. A multiplexer's OSC 52 passthrough is not handled. Test `secret_never_copied`.

Change (controller call of scaas-tui plan T7; owner: no; status: BUILT on branch `scaas-tui` (`053d5dc25`), UNAUDITED): the T6 paragraph's "the SDK's operation id" is not the digest: `Op::submit` (and `submit_registry_write`, `submit_native_send`) returns the id of the row it wrote, a random UUID (`vault::uuid4`), and keeps `Prepared::id()`, the typed digest, as the row's `digest`. The copy key copies that operation id (a public value of this data directory); the digest is not on every row (rows read from `wallet history` carry the id only), so it is not copied.
