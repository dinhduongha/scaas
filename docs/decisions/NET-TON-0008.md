### NET-TON-0008 — One GRAM passkey set by set_key
- old: R10-6 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0008 · superseded-by: —

**Rule.** A GRAM wallet holds one passkey, attached or detached by `set_key`, which must carry a proof of possession of the attached key; origins match exactly.
**Why.** One passkey is enough for the portal, and many passkeys with a guardian stay a seam because only the EVM subject account has the full lifecycle; the proof of possession comes from NET-ALL-0020.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 29.
