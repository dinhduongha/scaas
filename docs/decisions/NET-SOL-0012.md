### NET-SOL-0012 — Precompile introspection rules
- old: RS12-10 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0012 · superseded-by: —

**Rule.** Precompile introspection: the instruction is loaded through the checked sysvar, must be the right precompile, every instruction index must be `u16::MAX`, and pk + message are compared byte for byte.
**Why.** The checked loader blocks a fake Instructions sysvar (the class of the 2022 Wormhole exploit), and comparing pk and message byte for byte, with every index pointing at the precompile instruction itself, avoids the improper-introspection flaw of only checking that some ed25519 instruction exists.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 709.
