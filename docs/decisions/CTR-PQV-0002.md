### CTR-PQV-0002 — `PqVault` is a generic factory class of its own, not class 3; namespace `scaas.pqvault`; an owner UA without power
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0002 · superseded-by: —

**Rule.** Owner 2026-11-17, V10: a new generic factory class (clients take a class 3 instance as a `PqChat`). Release, `initialize`, env check and introspection as CTR-CHAT-0002; state in the ERC-7201 namespace `scaas.pqvault`. The class id is a controller call (CTR-PQV-0013).
**Why.** One reviewed code for every vault operator, as tokens, DEXes and PqChat; vault traffic apart from chat.
**Cost if wrong.** A client that took a chat instance as a vault, or the reverse, would misread every record.
**Source.** owner 2026-11-17 (V10); spec `superpowers/specs/2026-11-17-pqvault.md` §5.1. Status: SPECIFIED.
