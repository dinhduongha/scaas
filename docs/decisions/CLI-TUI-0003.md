### CLI-TUI-0003 — Every write starts from a user action; operation states and their ends are the SDK's
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0003 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0003).) Relayed operations end `Landed`, `Consumed`, `Expired` only, a failed or replaced self-relay transaction in flight; an EVM native send ends on its transaction's terminal facts; never failed or dead while it may land; resend (with the stored fields beside the new quote) and cancel (reviewed) by the user only; nothing by a timer, an event or a decrypted value; locking the one automatic action.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Follows CLI-SDK-0018 and the standing rule never to report `dead` while a transaction may still land; the two classes follow SDK spec §13.5 (Fable U12, U26). No action from a decrypted value keeps the TUI out of the decryption-oracle class (ARCH-POS-0013).
**Cost if wrong.** A user re-signs an operation that later lands twice; a failed native send shown in flight for ever.
**Source.** CLI-SDK-0018, CLI-RPC-0009, ARCH-POS-0013; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §5.5, §5.6, §18.
